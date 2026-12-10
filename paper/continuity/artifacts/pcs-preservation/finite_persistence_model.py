#!/usr/bin/env python3
"""Finite ordering/controller model, NOT native or hardware power-loss evidence.

Two independent files on one assumed flush domain. Each writer issues two COW
data pages, an ordering barrier, one authenticated commit marker, a second
barrier, and a per-file push before enrolling in a shared completion round.
Durability may advance one page at a time. A successful full flush makes all
pushed bytes present at its snapshot durable; a failing flush grants no success.
Late enrolments receive a different completion. Each successful return permits
a durable Witness advance, exact installation and then one private computation.

The model explicitly assumes COW preservation of the old generation,
prefix ordering at barriers, authenticated atomic commit-marker interpretation,
and device-wide coverage of pre-snapshot pushed writes. It checks the resulting
finite consequences and exhibits counterexamples when assumptions/gates are
removed. It does not validate these hardware assumptions or simulate redb.
"""
from collections import deque
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
NAMES = ("A", "B")
MASKS = (0b000111, 0b111000)
DATA = (0b000011, 0b011000)
MARK = (0b000100, 0b100000)


@dataclass(frozen=True)
class State:
    phase: tuple = (0, 0)  # 0 init, 1 data, 2 order, 3 marker, 4 order, 5 push, 6 enrolled
    stable: int = 0
    waiting: int = 0
    active: int = 0
    cover: int = 0
    leader: int = -1
    result: tuple = (0, 0)  # 0 pending, 1 success, 2 failure
    logical: tuple = (0, 0)  # 0 none, 1 returned, 2 Witness, 3 installed, 4 private
    credited: int = 0


def changed(values, i, value):
    result = list(values)
    result[i] = value
    return tuple(result)


def has_target(state, i):
    return (state.stable & MASKS[i]) == MASKS[i]


def written(state):
    result = 0
    for i, phase in enumerate(state.phase):
        if phase >= 1:
            result |= DATA[i]
        if phase >= 3:
            result |= MARK[i]
    return result


def pushed(state):
    return sum(MASKS[i] for i, phase in enumerate(state.phase) if phase >= 5)


def projection(state, i):
    if not (state.stable & MARK[i]):
        return "old"
    if has_target(state, i):
        return "exact-target"
    return "incomplete-target-marker"


def describe(state):
    return {
        "phase": dict(zip(NAMES, state.phase)),
        "durable_bits": format(state.stable, "06b"),
        "recovery": {name: projection(state, i) for i, name in enumerate(NAMES)},
        "waiting": [NAMES[i] for i in range(2) if state.waiting & (1 << i)],
        "active": [NAMES[i] for i in range(2) if state.active & (1 << i)],
        "flush_snapshot_bits": format(state.cover, "06b"),
        "result": {name: ("pending", "success", "failure")[state.result[i]] for i, name in enumerate(NAMES)},
        "logical": {name: ("none", "returned", "Witness-advanced", "installed", "private-computed")[state.logical[i]] for i, name in enumerate(NAMES)},
        "credited_snapshot": [NAMES[i] for i in range(2) if state.credited & (1 << i)],
    }


def violations(state):
    failed = set()
    for i in range(2):
        target = has_target(state, i)
        if projection(state, i) == "incomplete-target-marker":
            failed.add("crash_recovers_only_old_or_exact_target")
        if state.result[i] == 1 and not (state.credited & (1 << i)):
            failed.add("completion_belongs_to_enrolled_snapshot")
        if state.logical[i] >= 1 and not target:
            failed.add("successful_return_implies_durable_target")
        if state.logical[i] >= 2 and not target:
            failed.add("Witness_advance_has_retained_target")
        if state.logical[i] >= 3 and not target:
            failed.add("installation_has_exact_retained_target")
        if state.logical[i] >= 4 and not target:
            failed.add("private_computation_follows_retention")
        if state.result[i] == 2 and state.logical[i] > 0:
            failed.add("failed_completion_never_releases_owner")
    return sorted(failed)


def transitions(state, mode):
    for i, name in enumerate(NAMES):
        phase = state.phase[i]
        if phase < 6:
            labels = (
                "issue both target data pages",
                "order barrier (removed)" if mode == "remove_ordering" else "order data before marker",
                "issue target commit marker",
                "second ordering barrier",
                "push this file",
                "enrol for a completion",
            )
            updates = {"phase": changed(state.phase, i, phase + 1)}
            if phase == 5:
                updates["waiting"] = state.waiting | (1 << i)
            yield name + ": " + labels[phase], replace(state, **updates)

    unstored = written(state) & ~state.stable
    for bit in range(6):
        value = 1 << bit
        if not (unstored & value):
            continue
        i = bit // 3
        is_marker = bit % 3 == 2
        if is_marker and mode != "remove_ordering" and (state.stable & DATA[i]) != DATA[i]:
            continue
        part = "marker" if is_marker else "data page " + str(bit % 3)
        yield NAMES[i] + ": persist " + part, replace(state, stable=state.stable | value)

    if state.active == 0 and state.waiting:
        for leader in range(2):
            if not (state.waiting & (1 << leader)):
                continue
            coverage = pushed(state)
            if mode == "file_only_full_flush":
                coverage &= MASKS[leader]
            members = "".join(NAMES[i] for i in range(2) if state.waiting & (1 << i))
            yield "snapshot batch " + members + " led by " + NAMES[leader], replace(
                state, active=state.waiting, waiting=0, cover=coverage, leader=leader
            )

    if state.active:
        for success in (True, False):
            ack_members = state.active
            waiting = state.waiting
            if success and mode == "acknowledge_late_arrivals":
                ack_members |= waiting
                waiting = 0
            results = list(state.result)
            for i in range(2):
                if ack_members & (1 << i):
                    results[i] = 1 if success else 2
            label = "full flush succeeds" if success else "full flush fails; withhold success"
            yield label, replace(
                state, active=0, waiting=waiting, cover=0, leader=-1,
                stable=state.stable | (state.cover if success else 0),
                result=tuple(results),
                credited=state.credited | (state.active if success else 0),
            )

    for i, name in enumerate(NAMES):
        stage = state.logical[i]
        if stage == 0:
            normal = state.result[i] == 1
            early = mode == "return_before_full_completion" and state.phase[i] == 6 and state.result[i] == 0
            if normal or early:
                label = "return owner after success" if normal else "EARLY return before full completion"
                yield name + ": " + label, replace(state, logical=changed(state.logical, i, 1))
        elif stage < 4:
            labels = {1: "advance durable Witness", 2: "install exact retained target", 3: "private computation"}
            yield name + ": " + labels[stage], replace(state, logical=changed(state.logical, i, stage + 1))


def trace_to(state, parents):
    out = []
    while parents[state] is not None:
        parent, action = parents[state]
        out.append({"event": action, "after": describe(state)})
        state = parent
    out.reverse()
    return out


def explore(mode):
    initial = State()
    queue = deque([initial])
    parents = {initial: None}
    edges = 0
    terminal = 0
    failures = {}
    examples = {}
    recovery_images = set()
    max_depth = 0
    depth = {initial: 0}
    while queue:
        state = queue.popleft()
        max_depth = max(max_depth, depth[state])
        recovery_images.add((state.stable, state.logical))
        for prop in violations(state):
            if prop not in failures:
                failures[prop] = {
                    "events": trace_to(state, parents) + [{"event": "crash and inspect the retained image", "after": describe(state)}],
                    "state": describe(state),
                }
        if "failed_completion_with_exact_target" not in examples:
            if any(state.result[i] == 2 and has_target(state, i) for i in range(2)):
                examples["failed_completion_with_exact_target"] = trace_to(state, parents)
        if "batch_members_recover_different_generations_before_success" not in examples:
            if state.active == 3 and projection(state, 0) != projection(state, 1):
                examples["batch_members_recover_different_generations_before_success"] = trace_to(state, parents)
        if "late_arrival_is_not_credited_by_active_round" not in examples:
            if any(state.result[i] == 1 for i in range(2)) and state.waiting:
                examples["late_arrival_is_not_credited_by_active_round"] = trace_to(state, parents)
        actions = list(transitions(state, mode))
        if not actions:
            terminal += 1
        for action, next_state in actions:
            edges += 1
            if next_state not in parents:
                parents[next_state] = (state, action)
                depth[next_state] = depth[state] + 1
                queue.append(next_state)
    return {
        "mode": mode,
        "states_explored": len(parents),
        "transitions_explored": edges,
        "terminal_states": terminal,
        "max_shortest_path_depth": max_depth,
        "distinct_durable_and_logical_cut_projections": len(recovery_images),
        "properties_checked": [
            "crash_recovers_only_old_or_exact_target",
            "completion_belongs_to_enrolled_snapshot",
            "successful_return_implies_durable_target",
            "Witness_advance_has_retained_target",
            "installation_has_exact_retained_target",
            "private_computation_follows_retention",
            "failed_completion_never_releases_owner",
        ],
        "violated_properties": sorted(failures),
        "shortest_counterexamples": failures,
        "selected_valid_boundary_examples": examples,
    }


def main():
    modes = [
        "ordered_shared_completion",
        "remove_ordering",
        "return_before_full_completion",
        "acknowledge_late_arrivals",
        "file_only_full_flush",
    ]
    results = []
    for mode in modes:
        result = explore(mode)
        results.append(result)
        print(json.dumps({k: result[k] for k in ("mode", "states_explored", "transitions_explored", "violated_properties")}), flush=True)
    if results[0]["violated_properties"]:
        raise AssertionError("The stated finite model violates its claimed normal invariants")
    expected = {
        "remove_ordering": "crash_recovers_only_old_or_exact_target",
        "return_before_full_completion": "Witness_advance_has_retained_target",
        "acknowledge_late_arrivals": "completion_belongs_to_enrolled_snapshot",
        "file_only_full_flush": "successful_return_implies_durable_target",
    }
    for result in results[1:]:
        if expected[result["mode"]] not in result["violated_properties"]:
            raise AssertionError("Required negative control did not separate: " + result["mode"])
    packet = {
        "schema": "qperiapt-two-writer-finite-ordering-model-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "scope": "Finite abstract controller/media model only; not an execution of Q-Periapt, redb, APFS or any physical power-loss experiment.",
        "model_bound": "Two independent files; one target transaction per file; two data pages and one commit marker per target; one bounded call per writer; no retries after restart.",
        "assumptions": [
            "Old generation is preserved by copy-on-write until target commit selection.",
            "Each commit marker is authenticated and atomic at this abstraction level.",
            "The ordering barrier enforces durable data-before-marker ordering.",
            "Every enrolled waiter has pushed its own file before joining.",
            "A successful full flush covers all pre-snapshot pushed writes in the assumed shared domain.",
            "An error or interrupted leader grants no successful completion.",
            "Witness advancement is a durable operation sequenced after successful retention return.",
            "Exact installation reuses the same target identity and randomness; no resampling is represented.",
        ],
        "not_modeled": [
            "Concrete redb pages, repair rules, checksums, byte tears and allocator reuse.",
            "OS/driver/firmware/device support for barrier or device-wide flush coverage.",
            "Cross-process locking, topology changes, read snapshots, queue capacity 16, nested commits and file resize.",
            "Cryptographic games, capture oracles, leakage, entropy quality or private computation internals.",
            "Unbounded crashes, repeated transactions, liveness, real-time performance, or recovery execution after restart.",
        ],
        "results": results,
    }
    (ROOT / "finite_model_results.json").write_text(json.dumps(packet, indent=2) + "\n")


if __name__ == "__main__":
    main()

