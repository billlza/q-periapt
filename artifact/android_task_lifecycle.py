"""Run the task input regression in a nondebuggable, R8-optimized Android APK."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
INSTRUMENT = "dev.qperiapt.android.InputLifecycleInstrumentation"


def execute(args):
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    sdk = args.sdk.resolve()
    tools = sdk / "build-tools/36.0.0"
    android = sdk / "platforms/android-36/android.jar"
    java = args.jdk.resolve() / "bin"
    adb = [sdk / "platform-tools/adb", "-s", args.device]
    package = "dev.qperiapt.test.ownership.p" + uuid.uuid4().hex
    archive = args.aar.resolve()
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != args.aar_sha256:
        raise ValueError("AAR digest mismatch")

    def run(label, argv, **kwargs):
        result = subprocess.run(argv, cwd=out, capture_output=True, timeout=180, **kwargs)
        (out / (label + ".stdout")).write_bytes(result.stdout)
        (out / (label + ".stderr")).write_bytes(result.stderr)
        if result.returncode:
            raise RuntimeError(f"{label} failed ({result.returncode}); see {out}")
        return result.stdout.decode().strip()

    abi = run("device-abi", [*adb, "shell", "getprop", "ro.product.cpu.abi"])
    api = run("device-api", [*adb, "shell", "getprop", "ro.build.version.sdk"])
    source = ROOT / "bindings/android/src"
    classes = out / "classes"
    classes.mkdir()
    libraries = {}
    with zipfile.ZipFile(archive) as aar:
        (out / "sdk.jar").write_bytes(aar.read("classes.jar"))
        consumer_rules = aar.read("proguard.txt").decode()
        for name in ("libq_periapt_ffi_abi2.so", "libqperiapt_jni_abi2.so"):
            libraries[f"lib/{abi}/{name}"] = aar.read(f"jni/{abi}/{name}")
    compiler = [java / "javac", "--release", "11", "-Xlint:all", "-Werror", "-d", classes]
    sdk_jar = out / "sdk.jar"
    if args.source_facade:
        run("compile-sdk", [*compiler, *sorted((source / "main/java/dev/qperiapt/android").glob("*.java"))])
        sdk_jar = out / "candidate-sdk.jar"
        run("archive-sdk", [java / "jar", "cf", sdk_jar, "-C", classes, "."])
    tests = out / "tests"
    tests.mkdir()
    run("compile-tests", [java / "javac", "--release", "11", "-Xlint:all", "-Werror", "-cp",
                          os.pathsep.join(map(str, (sdk_jar, android))), "-d", tests,
                          *[source / "test/java/dev/qperiapt/android" / name for name in
                            ("QPeriaptSDKTest.java", "InputLifecycleInstrumentation.java")]])
    run("archive-tests", [java / "jar", "cf", "tests.jar", "-C", tests, "."])
    rules = out / "test.pro"
    rules.write_text(consumer_rules + f"\n-keep class {INSTRUMENT} {{ *; }}\n"
                     "-keepclassmembers,allowoptimization class dev.qperiapt.android.QPeriaptSDK$OwnedTask "
                     "{ byte[] input; }\n")
    dex = out / "dex"
    dex.mkdir()
    run("r8", [java / "java", "-cp", tools / "lib/d8.jar", "com.android.tools.r8.R8",
               "--release", "--min-api", "23", "--lib", android, "--pg-conf", rules,
               "--output", dex, sdk_jar, "tests.jar"])
    manifest = out / "AndroidManifest.xml"
    manifest.write_text(f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                        f'package="{package}"><uses-sdk android:minSdkVersion="23" android:targetSdkVersion="36"/>'
                        '<application android:extractNativeLibs="false" android:debuggable="false"/>'
                        f'<instrumentation android:name="{INSTRUMENT}" android:targetPackage="{package}"/></manifest>')
    assets = out / "assets"
    assets.mkdir()
    shutil.copyfile(ROOT / "bindings/signed-policy-vectors.json", assets / "signed-policy-vectors.json")
    run("link", [tools / "aapt2", "link", "-I", android, "--manifest", manifest, "-A", assets, "-o", "raw.apk"])
    with zipfile.ZipFile(out / "raw.apk", "a") as apk:
        for name, data in libraries.items():
            apk.writestr(name, data)
        for entry in sorted(dex.glob("classes*.dex")):
            apk.write(entry, entry.name)
    run("align", [tools / "zipalign", "-P", "16", "4", "raw.apk", "aligned.apk"])
    apk = out / "consumer.apk"
    with tempfile.TemporaryDirectory() as td:
        key = Path(td) / "test.p12"
        env = dict(os.environ, QPERIAPT_TEST_KEY_PASSWORD=secrets.token_hex(20))
        run("test-key", [java / "keytool", "-genkeypair", "-keystore", key, "-alias", "test",
                         "-storepass:env", "QPERIAPT_TEST_KEY_PASSWORD", "-keyalg", "RSA",
                         "-keysize", "2048", "-dname", "CN=Temporary Android Test", "-validity", "1"], env=env)
        run("sign", [tools / "apksigner", "sign", "--ks", key, "--ks-pass", "env:QPERIAPT_TEST_KEY_PASSWORD",
                     "--out", apk, "aligned.apk"], env=env)
    run("verify-signature", [tools / "apksigner", "verify", apk])
    installed = run("install", [*adb, "install", "-t", apk])
    if "Success" not in installed.splitlines():
        raise RuntimeError(f"install failed: {installed}")
    try:
        observation = run("instrument", [*adb, "shell", "am", "instrument", "-w", package + "/" + INSTRUMENT])
    finally:
        if run("uninstall", [*adb, "uninstall", package]) != "Success":
            raise RuntimeError(f"could not remove temporary test package {package}")
    passed = ("INSTRUMENTATION_RESULT: lifecycle=SDK_ANDROID_TASK_INPUT_PASS" in observation.splitlines()
              and "INSTRUMENTATION_CODE: -1" in observation.splitlines())
    report = {"passed": passed, "device_api": api, "abi": abi, "aar_sha256": digest,
              "facade": "source" if args.source_facade else "aar", "sdk_jar_sha256":
              hashlib.sha256(sdk_jar.read_bytes()).hexdigest(), "apk_sha256": hashlib.sha256(apk.read_bytes()).hexdigest()}
    (out / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    if not passed:
        raise ValueError(f"instrumentation failed; see {out / 'instrument.stdout'}")
    print(json.dumps(report))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("sdk", "jdk", "aar", "output"):
        parser.add_argument("--" + argument, type=Path, required=True)
    parser.add_argument("--aar-sha256", required=True)
    parser.add_argument("--device", required=True)
    parser.add_argument("--source-facade", action="store_true",
                        help="test the source Java facade against the selected AAR's exact native libraries")
    execute(parser.parse_args())
