#!/bin/sh
# Eclipse Compiler for Java 3.39.0, Android platform android-35 r2, build tools 35.0.0.
# ANDROID_JAR, BUILD_TOOLS, ECJ_JAR point to downloaded official toolchain components.
# SIGNING_KEYSTORE and SIGNING_PASSWORD select a local Android test signer.
set -eu
source_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/classes" "$work/dex"
java -jar "$ECJ_JAR" -1.8 -bootclasspath "$ANDROID_JAR" -d "$work/classes" "$source_dir/Companion.java"
"$BUILD_TOOLS/d8" --min-api 23 --lib "$ANDROID_JAR" --output "$work/dex" "$work"/classes/dev/qperiapt/rtl/companion/*.class
"$BUILD_TOOLS/aapt2" link --manifest "$source_dir/AndroidManifest.xml" -I "$ANDROID_JAR" -o "$work/base.apk"
python3 - "$work" <<'PY'
from pathlib import Path
from sys import argv
from zipfile import ZipFile
work = Path(argv[1])
with ZipFile(work / "base.apk", "a") as apk:
    apk.write(work / "dex" / "classes.dex", "classes.dex")
PY
"$BUILD_TOOLS/zipalign" -P 16 4 "$work/base.apk" "$work/aligned.apk"
"$BUILD_TOOLS/apksigner" sign --ks "$SIGNING_KEYSTORE" --ks-pass env:SIGNING_PASSWORD --out "$1" "$work/aligned.apk"
"$BUILD_TOOLS/apksigner" verify "$1"
