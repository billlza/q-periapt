# JDK selection for Android Gradle dependency transfer

[PR 244 review comment 4922248998](https://github.com/billlza/q-periapt/pull/244#discussion_r4922248998) links to [alert 3611](https://github.com/billlza/q-periapt/security/code-scanning/3611). Check 152137807087 reported `artifact/android_gradle_cache.py` line 55, columns 36–40 on head `85f689e1c11a00ad39fb54002f4ebdb57ea6ebb9`. The original code resolved a JDK home from the process environment. The downloaded Python SARIF artifact's SHA-256 and source identity match [run 49425705689](https://github.com/billlza/q-periapt/actions/runs/49425705689). The exact recorded annotation and analyzed merge identity are in `original-annotation.json`.

## Selection and admission

The pinned [setup-java implementation](https://github.com/actions/setup-java/blob/b6effb05e454b25005698d916606bdc6ffcbf961/src/distributions/base-installer.ts#L326-L340) publishes its selected installation as both a step output and `JAVA_HOME`. The producer and both consumers now check exact agreement before resolving the step output. The [Ubuntu image build](https://github.com/actions/runner-images/blob/869a8c5bac4db14fb1aa56a3a3aa28db5b23e253/images/ubuntu/scripts/build/install-java-tools.sh#L38-L72) can install an `x64` link to the packaged JDK. The image sources and an earlier hosted observation are recorded in `selected-jdk.json`. The workflow supports that alias by resolving only the already matched step output. Resolution must succeed before either canonical value is exported.

The Python helper checks that the canonical values agree, rejects noncanonical spelling, then reads only the fixed `release` leaf through the repository's descriptor-based no-follow reader. The stable file must be regular, nonempty, single-link and at most 1 MiB. The release SHA-256 remains in the seed receipt. Preparation checks it before invoking the wrapper. The run, source, AAR, manifest, artifact and per-file checks remain in place.

## Local verification

- `inputs.json` records the base and candidate identities, four-file patch digest, JDK, Gradle and Python. The patch applied and reversed cleanly.
- `test-314.log` records 104 passing tests on CPython 3.14.7, including 11 transfer tests. The new cases check mismatched selection, invalid path forms, links and empty metadata.
- `negative-controls.json` records nine independent restore refusals. Each left the consumer cache absent.
- `hosted-alias-results.json` records eight shell cases across both jobs. The extracted workflow commands admitted the tool-cache alias and the canonical JDK. They rejected a missing selection and different raw names for the same target.
- `plugin-log.json` and `plugin-relocation.json` record a synthetic Maven dependency, plugin marker, plugin JAR and freshly staged exclusive local AAR. After the remote fixture and producer were removed, two clean offline Gradle 9.7.1 builds loaded the plugin, selected the intended local AAR and produced the same class digest as the online build.
- `workflow-lint.json` preserves both actionlint 1.7.12 reports. Both exited 1 with the same two pre-existing unknown-runner diagnostics for `ubuntu-26.04`.

The original GitHub check predates this change. Hosted CodeQL classification, Android Gradle Plugin builds, device execution and independent replay require fresh hosted results.

## Reproduction

Use an isolated parent directory containing the pinned Gradle distribution archive, extracted `gradle-9.7.1`, extracted `jdk21` and a `work` directory. Place the candidate checkout at `work/src`, this packet at `work/evidence`, and set `QPERIAPT_PYTHON` to an absolute CPython 3.14.7 executable. Run from `work`.

```sh
(cd evidence && sha256sum --check SHA256SUMS)
sh evidence/test-command.sh.txt
(cd src && sh artifact/python-run.sh - < ../evidence/negative-controls.py.txt)
(cd src && sh artifact/python-run.sh - < ../evidence/check-hosted-alias.py.txt)
mkdir verification
(cd verification && "$QPERIAPT_PYTHON" -I -S -B ../evidence/plugin-probe.py.txt)
```
