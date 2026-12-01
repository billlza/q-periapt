# Durable application effects on a full volume

The two real TLS peers use a disposable, 32 MiB HFS+ disk image for the
receiving application's effect record. The volume is filled until the OS
returns ENOSPC. The protocol journals remain writable. A failed application
write must withhold confirmation. After restoring space, the original sender
must reopen the same outbox and obtain one durable effect and a confirmed ACK.

With no free data blocks, both versions recovered. When 8 KiB was freed
before attempting the 16 KiB payload, the release consumer created the effect
filename and the write failed, leaving a zero-byte file. Retrying the same ID
then failed its existing-effect comparison. The corrected example publishes a
fully synchronized private record atomically. It left the effect absent on
failure. The original 16,493-byte wire then completed once after space returned.
This result covers the external example's file-based effect/deduplication
contract. An application with a separate business database must commit its
own effect and deduplication record in one transaction.

The experiment uses newly created images, checks their mount identities and
capacities, and detaches them after each test. It only fills the test mount.
Run on macOS after building the [archive-based owners](../upgrade/README.md).

```sh
tool=research/continuity-persistence-030/disk/run.py
python3 "$tool" build target/upgrade-build target/full-volume-build
python3 "$tool" run target/full-volume-build target/full-volume-zero
python3 "$tool" run target/full-volume-build target/full-volume-partial --headroom 8192
```

[Completely full volume](evidence/full.json) · [Partial-write window](evidence/short-write.json)
