"""Exercise both sides of storage selection under a real child-only Linux thread refusal."""
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time


def wait_marker(child, marker):
    stop = time.monotonic() + 45
    while not marker.is_file():
        if child.poll() is not None or time.monotonic() >= stop:
            raise RuntimeError(f"missing {marker.name}, child status {child.poll()}")
        time.sleep(0.02)


def run(out):
    artifacts = (json.loads(line) for line in (out / "compiler.jsonl").read_bytes().splitlines())
    exe, = [record["executable"] for record in artifacts if record.get("reason") == "compiler-artifact"
            and record.get("executable") and record["profile"]["test"]
            and record["target"]["name"] == "q_periapt_continuity_identity_candidate"
            and set(record["target"]["kind"]) == {"rlib", "cdylib"}]
    test = "anchor::store::tests::mixed_commands::worker_limit::kernel_refusal_preserves_original_mixed_commands_and_receipts"
    parent = resource.getrlimit(resource.RLIMIT_NPROC)
    results = []
    for phase in ("before-verification", "after-verification"):
        folder = out / phase
        folder.mkdir(mode=0o700)
        env = dict(os.environ, QP_MIXED_LIMIT_DIR=str(folder), QP_MIXED_LIMIT_PHASE=phase)
        with (folder / "stdout").open("xb") as stdout, (folder / "stderr").open("xb") as stderr:
            child = subprocess.Popen([exe,"--exact",test,"--test-threads=1"], env=env, stdout=stdout, stderr=stderr)
            try:
                wait_marker(child,folder / "ready")
                original = resource.prlimit(child.pid,resource.RLIMIT_NPROC)
                if original[0] == 0:
                    raise RuntimeError("child started with no process allowance")
                resource.prlimit(child.pid,resource.RLIMIT_NPROC,(0,original[1]))
                restricted = resource.prlimit(child.pid,resource.RLIMIT_NPROC)
                if restricted != (0,original[1]):
                    raise RuntimeError("child restriction did not take effect")
                (folder / "restricted").write_bytes(b"read back")
                wait_marker(child,folder / "signed")
                resource.prlimit(child.pid,resource.RLIMIT_NPROC,original)
                if resource.prlimit(child.pid,resource.RLIMIT_NPROC) != original:
                    raise RuntimeError("child limit did not restore")
                (folder / "restored").write_bytes(b"read back")
                status = child.wait(timeout=45)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=10)
        if (status != 0 or b"1 passed; 0 failed; 0 ignored;" not in (folder / "stdout").read_bytes()
                or (folder / "complete").read_bytes() != b"two exact advances" or parent != resource.getrlimit(resource.RLIMIT_NPROC)):
            raise RuntimeError("child qualification failed at " + phase)
        results.append({"phase":phase,"exit":status,"original":original,"restricted":restricted,"restored":original})
    with (out / "KERNEL_LIMIT.json").open("x") as stream:
        json.dump({"parent_before_and_after":parent,"cases":results},stream,indent=2,sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
