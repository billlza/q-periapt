"""Interleave two SDK executables at a test block boundary on one logical CPU."""
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CASES = ("kem_rc", "direct_rc", "kem_lc", "direct_lc", "warm_rc", "compact_rc", "full_rc")
# Upper/lower case are distinct processes of the same binary.
ORDERS = ("ABba", "BAab", "abBA", "baAB")
SLOTS = "AaBb"


def stage(src):
    """Instrument the temporary test copy only. No I/O inside any timed interval."""
    text = src.read_text()
    anchor = "        let first = (seed + i) % 2 == 0;"
    if text.count(anchor) != 1:
        raise ValueError("provider fixture changed")
    text = text.replace(anchor, '''        println!("READY,{label},{seed},{n},{i}");
        std::io::Write::flush(&mut std::io::stdout()).expect("announce");
        let mut ticket = String::new();
        std::io::stdin().read_line(&mut ticket).expect("controller");
        assert_eq!(ticket.trim(), format!("{label},{seed},{n},{i}"));
''' + anchor)
    ack = "        if i != 0 {"
    if text.count(ack) != 1:
        raise ValueError("unexpected result fixture")
    text = text.replace(ack, '''        if i == 0 {
            println!("WARM,{label},{seed},{n},{i}");
        }
''' + ack)
    src.write_text(text)


def plan(rep):
    for seed in (203040, 203041):
        for case, name in enumerate(CASES):
            n = 64 if name.startswith("kem_") else 32
            for block in range(33):
                # Each outer ordering occurs for both inner orderings.
                order = ORDERS[((block // 2) + seed + case + rep) % 4]
                yield f"{name},{seed},{n},{block}", order


def run(out, rep, binaries):
    sub = out / str(rep)
    sub.mkdir()
    children, logs = {}, {}
    try:
        for slot in SLOTS:
            logs[slot] = (sub / (slot + ".log")).open("w")
            children[slot] = subprocess.Popen(
                [binaries[slot.upper()], "tests::comparison::compare_providers",
                 "--exact", "--nocapture"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

        def next_line(slot):
            line = children[slot].stdout.readline()
            if not line:
                raise RuntimeError(f"premature EOF at {slot}")
            logs[slot].write(line)
            return line.strip()

        with (sub / "order.csv").open("w") as journal:
            schedule = list(plan(rep))
            def ready(slot, ticket):
                while True:
                    line = next_line(slot)
                    if "READY," in line:
                        if line.split("READY,",1)[1] != ticket:
                            raise ValueError("unexpected block")
                        return
                    if "PAIR," in line or "WARM," in line:
                        raise ValueError("duplicate block")
            for slot in SLOTS:
                ready(slot, schedule[0][0])
            for idx, (ticket, order) in enumerate(schedule):
                measured = not ticket.endswith(",0")
                for slot in order:
                    proc = children[slot]
                    proc.stdin.write(ticket + "\n")
                    proc.stdin.flush()
                    ack = next_line(slot)
                    if measured:
                        if not ack.startswith("PAIR," + ticket + ","):
                            raise ValueError(ack)
                    elif ack != "WARM," + ticket:
                        raise ValueError(ack)
                    # Park this child on its next input before releasing another one.
                    if idx + 1 < len(schedule):
                        ready(slot, schedule[idx+1][0])
                    else:
                        logs[slot].write(proc.stdout.read())
                print(ticket, order, sep=",", file=journal)
        for slot, proc in children.items():
            proc.stdin.close()
            logs[slot].write(proc.stdout.read())
            if proc.wait(timeout=30):
                raise RuntimeError(f"test failed at {slot}")
    finally:
        for proc in children.values():
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdin.close()
            proc.stdout.close()
        for log in logs.values():
            log.close()


if __name__ == "__main__":
    if sys.argv[1] == "stage":
        stage(Path(sys.argv[2]))
    elif sys.argv[1] == "run":
        out = Path(sys.argv[2])
        core = min(os.sched_getaffinity(0))
        os.sched_setaffinity(0, {core})
        (out / "affinity.txt").write_text(str(core) + "\n")
        bins = {s: (out / s / "comparison.sha256").read_text().split(maxsplit=1)[1].strip()
                for s in "AB"}
        for rep in range(2):
            run(out, rep, bins)
    else:
        raise ValueError("stage or run")
