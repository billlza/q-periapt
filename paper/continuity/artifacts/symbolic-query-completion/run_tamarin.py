#!/usr/bin/env python3
"""Bounded, receipted Tamarin search/replay; does not change the input theory."""
from pathlib import Path
import argparse
import datetime
import hashlib
import json
import os
import re
import signal
import subprocess
import time

BASE = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def main():
    p = argparse.ArgumentParser()
    p.add_argument('input')
    p.add_argument('label')
    p.add_argument('--tamarin', default='tamarin-prover')
    p.add_argument('--maude', default='maude')
    p.add_argument('--search', action='store_true')
    p.add_argument('--heuristic', default='C')
    p.add_argument('--depth', type=int, default=30)
    p.add_argument('--seconds', type=int, default=240)
    p.add_argument('--rss-mib', type=int, default=2300)
    p.add_argument('--heap-mib', type=int, default=1500)
    p.add_argument('--lemma')
    args = p.parse_args()
    import psutil
    inp = Path(args.input).resolve()
    outbase = BASE / 'tamarin' / args.label
    proof = outbase.with_suffix('.proof.spthy')
    stdout, stderr = outbase.with_suffix('.stdout'), outbase.with_suffix('.stderr')
    receipt = outbase.with_suffix('.receipt.json')
    assert not receipt.exists(), 'Use a fresh execution label'
    command = [args.tamarin, str(inp), '--with-maude=' + args.maude,
               '--derivcheck-timeout=60', '--quit-on-warning', '--output=' + str(proof)]
    if args.search:
        command += ['--prove' + ('=' + args.lemma if args.lemma else ''),
                    '--stop-on-trace=DFS', '--bound=' + str(args.depth),
                    '--heuristic=' + args.heuristic]
    command += ['+RTS', '-N1', '-M' + str(args.heap_mib) + 'M', '-c30', '-RTS']
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    before = sha(inp)
    start = time.monotonic()
    peak = 0
    stopped = None
    with stdout.open('wb') as out, stderr.open('wb') as err:
        process = subprocess.Popen(command, stdout=out, stderr=err, start_new_session=True)
        monitor = psutil.Process(process.pid)
        while process.poll() is None:
            try:
                members = [monitor] + monitor.children(recursive=True)
                current = sum(x.memory_info().rss for x in members if x.is_running())
                peak = max(peak, current)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                current = 0
            if current > args.rss_mib * 1024 * 1024:
                stopped = 'rss-limit'
            elif time.monotonic() - start > args.seconds:
                stopped = 'wall-time-limit'
            elif (BASE / 'tamarin/STOP').exists():
                stopped = 'coordinated-measurement-window'
            if stopped:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                break
            time.sleep(0.2)
        returncode = process.wait()
    text = stdout.read_text(errors='replace')
    rows = re.findall(r'^\s*(\w+) \((all-traces|exists-trace)\): (verified|analysis incomplete|falsified - found trace) \((\d+) steps\)', text, re.M)
    result = {
        'started_utc': started, 'elapsed_seconds': time.monotonic() - start,
        'command': command, 'input': str(inp.relative_to(BASE)),
        'input_sha256': before, 'input_unchanged': sha(inp) == before,
        'output': str(proof.relative_to(BASE)), 'output_sha256': sha(proof),
        'stdout_sha256': sha(stdout), 'stderr_sha256': sha(stderr),
        'returncode': returncode, 'resource_stop': stopped,
        'peak_process_tree_rss_bytes': peak, 'rss_limit_mib': args.rss_mib,
        'heap_limit_mib': args.heap_mib, 'workers': 1, 'search': args.search,
        'results': {n: {'mode': mode, 'status': status, 'steps': int(steps)}
                    for n, mode, status, steps in rows},
        'complete_terminal_summary': bool(rows) and returncode == 0 and stopped is None,
    }
    receipt.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    if returncode or stopped or not rows:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
