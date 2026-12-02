"""Count contention at the original flush starts under the registered look-back window."""
import argparse
import hashlib
import json
from pathlib import Path


def examine(root):
    cells = {}
    for block in range(2):
        for profile in ("local", "witness"):
            for lanes in (1, 4):
                name = f"{block}-{profile}-{lanes}"
                path = root / name / "result.json"
                raw = path.read_bytes()
                row = json.loads(raw)
                events = row["diagnostic"]
                if row["profile"] != profile or row["lanes"] != lanes or events != sorted(events, key=lambda e: e[0]):
                    raise ValueError("invalid original diagnostic cell " + name)
                pushes, starts, recent = 0, 0, 0
                last_push = None
                for ns, _, tag in events:
                    if tag == 3:
                        pushes += 1
                        last_push = ns
                    elif tag == 4:
                        starts += 1
                        if last_push is not None and ns - last_push <= 12_500_000:
                            recent += 1
                if starts != row["media_io"][3] or sum(e[2] == 2 for e in events) != pushes:
                    raise ValueError("original syscall counts differ in " + name)
                cells[name] = {"original_result_sha256": hashlib.sha256(raw).hexdigest(),
                               "completed_file_pushes": pushes, "full_starts": starts,
                               "full_starts_with_recent_push_completion": recent}
    return cells


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("diagnostic", type=Path)
    print(json.dumps(examine(parser.parse_args().diagnostic), indent=2, sort_keys=True))
