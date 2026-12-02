"""Enumerate durable observations for a proposed batch of disjoint ordinary Witness Advances."""

import itertools
import json
from typing import NamedTuple


class Entry(NamedTuple):
    head: int
    last_command: int


class State(NamedTuple):
    entries: tuple[Entry, ...]
    revision: int


class Advance(NamedTuple):
    subject: int
    expected: int
    target: int
    command_id: int


def advance(state, request):
    current = state.entries[request.subject]
    if current == Entry(request.target, request.command_id):
        return state, "already-applied"
    if current.head != request.expected:
        return state, "conflict"
    entries = list(state.entries)
    entries[request.subject] = Entry(request.target, request.command_id)
    return State(tuple(entries), state.revision + 1), "applied"


def subsets(values):
    for count in range(len(values) + 1):
        yield from map(frozenset, itertools.combinations(values, count))


def serial_observations(initial, requests):
    # An original request may be durable while its signed response is in flight.
    seen = set()
    for order in itertools.permutations(requests):
        state = initial
        completed = []
        seen.add((state, frozenset()))
        for request in order:
            state, outcome = advance(state, request)
            if outcome != "applied":
                raise ValueError("scenario includes a non-fresh Advance")
            completed.append(request.command_id)
            seen.update((state, replies) for replies in subsets(completed))
    return seen


def batch(initial, requests):
    if len({q.subject for q in requests}) != len(requests):
        raise ValueError("batch contains two Advances for the same subject")
    state = initial
    for q in requests:
        state, outcome = advance(state, q)
        if outcome != "applied":
            raise ValueError("the batch requires fresh matching expected heads")
    ids = tuple(q.command_id for q in requests)
    observations = {(state, replies) for replies in subsets(ids)}
    observations.add((initial, frozenset()))
    return observations


def check():
    rows = []
    for size in range(1, 5):
        original = State(tuple(Entry(7 + i, 80 + i) for i in range(size)), 30)
        requests = tuple(Advance(i, 7 + i, 8 + i, 90 + i) for i in range(size))
        sequential = serial_observations(original, requests)
        observed = batch(original, requests)
        if not observed <= sequential:
            raise AssertionError("a durable batch observation has no serial execution")
        retries = 0
        for state, replies in observed:
            for q in requests:
                recovered, outcome = advance(state, q)
                if state == original:
                    if replies or outcome != "applied" or recovered.revision != state.revision + 1:
                        raise AssertionError("retry before durable application did not advance once")
                elif outcome != "already-applied" or recovered != state:
                    raise AssertionError("retry after a lost reply changed the durable state")
                else:
                    other = q._replace(command_id=q.command_id + 100)
                    if advance(state, other) != (state, "conflict"):
                        raise AssertionError("a different command received exact-retry treatment")
                retries += 1
        # Exposing even one success before the atomic commit violates the reference.
        if (original, frozenset([requests[0].command_id])) in sequential:
            raise AssertionError("reference admitted an early success")
        try:
            batch(original, (*requests, requests[0]))
        except ValueError as error:
            if "same subject" not in str(error):
                raise
        else:
            raise AssertionError("overlapping subject was accepted")
        rows.append({"subjects": size, "serial_observations": len(sequential),
                     "batch_observations": len(observed), "original_retry_checks": retries})
    return {"ordinary_disjoint_advances": rows,
            "state": "per-subject head and last-command identity, global logical revision and exposed responses",
            "eligible_batch": "all requests already independently authorized and fresh; other actions serialized",
            "production_witness_batch_measured": False}


if __name__ == "__main__":
    print(json.dumps(check(), indent=2, sort_keys=True))
