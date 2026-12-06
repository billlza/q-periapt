#!/usr/bin/env python3
"""Bounded, receipted Tamarin search/replay; does not change the input theory."""
from pathlib import Path
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time

BASE = Path(__file__).resolve().parent
OUTPUT_SUFFIXES = ('.stdout', '.stderr', '.proof.spthy', '.receipt.json')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def theory_input(value):
    prefix = str(BASE) + os.sep
    absolute = os.path.abspath(value)
    if not absolute.startswith(prefix):
        absolute = os.path.abspath(BASE / value)
    if not absolute.startswith(prefix):
        raise ValueError('Select a theory inside the artifact directory')
    path = Path(absolute)
    if (path.suffix != '.spthy' or os.path.realpath(absolute) != absolute
            or not stat.S_ISREG(path.lstat().st_mode)):
        raise ValueError('Select a regular, non-symlink .spthy file inside the artifact directory')
    records = json.loads((BASE / 'artifact_manifest.json').read_bytes())['files']
    name = path.relative_to(BASE).as_posix()
    if name in records and sha(path) != records[name]['sha256']:
        raise ValueError(f'Recorded theory differs: {name}')
    return path


def execution_base(label):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*', label):
        raise ValueError('Use letters, digits, underscores, or hyphens for the execution label')
    directory = BASE / 'tamarin'
    if directory.is_symlink():
        raise ValueError('The Tamarin output directory must not be a symlink')
    path = os.path.abspath(directory / label)
    if not path.startswith(str(directory) + os.sep):
        raise ValueError('Execution label escapes the Tamarin directory')
    outbase = Path(path)
    if any(os.path.lexists(outbase.with_suffix(suffix)) for suffix in OUTPUT_SUFFIXES):
        raise FileExistsError('Use a fresh execution label')
    return outbase


def select_tool(name, requested, recorded_digests, require_recorded):
    directory, filename = os.path.split(requested)
    if filename != name:
        raise ValueError(f'Expected the recorded {name} executable')
    binary = shutil.which(name, path=directory or None)
    if not binary:
        raise ValueError(f'Cannot find the recorded {name} executable')
    resolved = os.path.realpath(binary)
    tool_dir = os.path.realpath(directory) if directory else os.path.dirname(resolved)
    if not resolved.startswith(tool_dir.rstrip(os.sep) + os.sep):
        raise ValueError(f'{name} escapes the selected tool directory')
    digest = sha(Path(resolved))
    if digest is None:
        raise ValueError(f'Expected a regular {name} executable')
    matches = digest == recorded_digests[name]
    if require_recorded and not matches:
        raise ValueError(f'Expected the published {name} digest from toolchain.json')
    return {'path': resolved, 'sha256': digest, 'matches_recorded_linux_binary': matches}


def publish_run(staged, destination):
    # Exclusive hard links publish files on the same filesystem; the receipt is last.
    published = []
    directory = os.open(destination.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for suffix in OUTPUT_SUFFIXES:
            source = staged.with_suffix(suffix)
            if suffix == '.proof.spthy' and not os.path.lexists(source):
                continue
            if not stat.S_ISREG(source.lstat().st_mode):
                raise ValueError(f'Unexpected Tamarin output type: {source.name}')
            target = destination.with_suffix(suffix).name
            os.link(source, target, dst_dir_fd=directory, follow_symlinks=False)
            published.append(target)
    except BaseException:
        for target in published:
            os.unlink(target, dir_fd=directory)
        raise
    finally:
        os.close(directory)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('input')
    p.add_argument('label')
    p.add_argument('--tamarin', default='tamarin-prover')
    p.add_argument('--maude', default='maude')
    p.add_argument('--require-recorded-tools', action='store_true',
                   help='require the exact Linux executable digests in toolchain.json')
    p.add_argument('--search', action='store_true')
    p.add_argument('--heuristic', default='C')
    p.add_argument('--depth', type=int, default=30)
    p.add_argument('--seconds', type=int, default=240)
    p.add_argument('--rss-mib', type=int, default=2300)
    p.add_argument('--heap-mib', type=int, default=1500)
    p.add_argument('--lemma')
    args = p.parse_args()
    inp = theory_input(args.input)
    destination = execution_base(args.label)
    tools = json.loads((BASE / 'toolchain.json').read_bytes())['tools']
    identities = {item['name']: item['executable_sha256'] for item in tools}
    tools_used = {
        'tamarin-prover': select_tool('tamarin-prover', args.tamarin, identities, args.require_recorded_tools),
        'maude': select_tool('maude', args.maude, identities, args.require_recorded_tools),
    }
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        staged = Path(temporary) / 'execution'
        result = run(args, inp, staged, destination, tools_used)
        publish_run(staged, destination)
    print(json.dumps(result, indent=2))
    if not result['complete_terminal_summary']:
        raise SystemExit(1)


def run(args, inp, outbase, destination, tools):
    import psutil
    proof = outbase.with_suffix('.proof.spthy')
    stdout, stderr = outbase.with_suffix('.stdout'), outbase.with_suffix('.stderr')
    receipt = outbase.with_suffix('.receipt.json')
    command = [tools['tamarin-prover']['path'], str(inp), '--with-maude=' + tools['maude']['path'],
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
        'command': command, 'tools': tools, 'input': str(inp.relative_to(BASE)),
        'input_sha256': before, 'input_unchanged': sha(inp) == before,
        'output': str(destination.with_suffix('.proof.spthy').relative_to(BASE)), 'output_sha256': sha(proof),
        'stdout_sha256': sha(stdout), 'stderr_sha256': sha(stderr),
        'returncode': returncode, 'resource_stop': stopped,
        'peak_process_tree_rss_bytes': peak, 'rss_limit_mib': args.rss_mib,
        'heap_limit_mib': args.heap_mib, 'workers': 1, 'search': args.search,
        'results': {n: {'mode': mode, 'status': status, 'steps': int(steps)}
                    for n, mode, status, steps in rows},
        'complete_terminal_summary': bool(rows) and returncode == 0 and stopped is None,
    }
    receipt.write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    main()
