# In-place owner upgrade

The old engine is the hash-verified published 0.2.0 crate. The candidate is the
same source with the incremental-intent reader/writer, local ACK group and
atomic example effect writer. The two executables have distinct hashes on
each platform. They use the original package lock and the original public TLS
workload. The consumer patch divides that workload at the point where the old
client and server close. The test clock advances past the original advertisement
and each owner must refresh its real enrolled roster using its authority.

The physical experiment provisions the responder, its signer and its prekeys on
the Android device. Both enrollment and reopens use the same absolute paths
there. The host verifies the public enrollment request and receives the signed
bootstrap advertisement. TLS credentials for this synthetic fixture are
provisioned before connection. A temporary USB TCP forward carries the
authenticated application traffic. The initial diagnostic tried transferring
a provisioned Mac installation directory to Android and received a configuration
conflict before bootstrap. The installed path binding is part of the product
contract.

The old responder exits immediately after the application effect is durable.
The old sender retains its original ciphertext. After upgrading both processes,
the confirmed message, context and ciphertext match their old values. The
physical responder retains exactly one effect file under the original message
ID, including after retry. The remaining local controls also run a candidate
sender with a release receiver, reconcile a committed Witness command after
losing its reply and inject sync failures at the original fanout barriers.
The physical run used local journal protection. The released engine and the
candidate consumer run as native executables on Android API 37.

The [physical observation](evidence/device.json) and [local observations](evidence/local.json)
record the executable identities and original-wire digests. Normal qualification
requires Python 3.12+, Cargo 1.98.1 and the release assets named in
`examples/first-use/run.py`. Use fresh directories. Only the physical commands
need an arm64 Android device, NDK r29 and matching Rust target support.

```sh
base=research/continuity-persistence-030/upgrade
python3 "$base/run.py" build "$ASSETS" target/upgrade-build
python3 "$base/run.py" run target/upgrade-build target/upgrade-local
python3 "$base/build_android.py" target/upgrade-build "$NDK" target/upgrade-android
python3 "$base/device.py" target/upgrade-build target/upgrade-device --adb "$ADB" --serial "$SERIAL"
```

The device runner removes the forward and its own temporary fixture. The
local raw test directories contain generated credentials and private journals.
Only the allowlisted public observations belong in a review packet.
