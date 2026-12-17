"""Reproduce all cumulative stack readings and balanced timing summaries."""
import json
import subprocess
import sys
from pathlib import Path
from statistics import median


def main():
    root = Path(__file__).resolve().parent
    for source in json.loads((root / "sources.json").read_text()):
        folder = root / source["directory"]
        print(folder.name)
        corpora = set()
        values = {"setup": [], "eight": []}
        for idx in range(1, 4):
            path = folder / f"blocks-{idx}.log"
            result = subprocess.check_output([sys.executable, "-ISB", str(root / "run.py"), str(path)])
            if result != (folder / f"summary-{idx}.txt").read_bytes():
                raise ValueError("replay differs")
            corpora.add(path.read_text().splitlines()[0])
            for line in result.decode().splitlines():
                row = line.split()
                if row[0] == "STACK2":
                    print(idx, row[1], row[-3], "bytes")
                elif row[0] == "RESULT":
                    values[row[1]].append(float(row[4]))
        if len(corpora) != 3:
            raise ValueError("corpus reuse")
        for mode, observations in values.items():
            if len(observations) != 3:
                raise ValueError("incomplete workload")
            print(mode, observations, "median of three paired medians (%)", median(observations))


if __name__ == "__main__":
    main()
