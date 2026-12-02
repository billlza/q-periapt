"""Enumerate crash observations at the two slots, intent, Witness and apply boundaries."""

import itertools
import json


def slots(*, ordered=True, durable_return=True):
    # The original primary is a valid two-phase slot. Its data pages stay
    # live until the selector changes. Two new pages and the inactive slot
    # may persist independently before the selector. A completed full sync
    # covers all four writes on this file.
    states = set()
    invalid = set()
    for page_a, page_b, slot, selector, returned in itertools.product((False, True), repeat=5):
        ready = page_a and page_b and slot
        if ordered and selector and not ready:
            continue
        if durable_return and returned and not (ready and selector):
            continue
        state = (page_a, page_b, slot, selector, returned)
        states.add(state)
        if (selector and not ready) or (returned and not selector):
            invalid.add(state)
    return states, invalid


def journal(witness):
    # Each selector names one complete old/new state by the slot invariant.
    # The remote Advance and local apply can start only after their predecessor
    # returned. A crash may lose a successful reply, including the last one.
    seen = set()
    for reserved, advanced, applied, reported in itertools.product((0, 1), repeat=4):
        if advanced > reserved or applied > (advanced if witness else reserved) or reported > applied:
            continue
        if not witness and advanced:
            continue
        if applied:
            observed = "exact-target"
        elif reserved:
            observed = "prior-with-exact-intent"
        else:
            observed = "prior"
        if reported and observed != "exact-target":
            raise ValueError("returned before exact target was durable")
        if advanced and observed == "prior":
            raise ValueError("advanced Witness without recoverable target")
        seen.add((reserved, advanced, applied, reported, observed))
    return [list(observation) for observation in sorted(seen)]


def media_round():
    # A full-sync call covers only files whose data had already reached the
    # device when the caller took its immutable participant snapshot.
    events = ("push0", "join0", "push1", "join1", "snapshot", "complete")
    checked = late = early = 0
    for sequence in itertools.permutations(events):
        at = {event: i for i, event in enumerate(sequence)}
        if at["snapshot"] > at["complete"]:
            continue
        for i in (0, 1):
            pushed, joined = at[f"push{i}"], at[f"join{i}"]
            if joined < at["snapshot"] < pushed:
                early += 1
        if any(at[f"push{i}"] > at[f"join{i}"] for i in (0, 1)):
            continue
        checked += 1
        for i in (0, 1):
            pushed, joined = at[f"push{i}"], at[f"join{i}"]
            if joined < at["snapshot"] and pushed >= at["snapshot"]:
                raise ValueError("successful member was not pushed before the full sync")
            if at["snapshot"] < pushed < joined < at["complete"]:
                late += 1
    if not min(checked, early, late):
        raise ValueError("missing group or negative control")
    return {
        "two_file_interleavings": checked,
        "invalid_members_with_early_enrolment": early,
        "invalid_members_if_late_joins_share_the_inflight_result": late,
    }


def verify():
    stable, invalid = slots()
    unordered = slots(ordered=False)[1]
    early_return = slots(durable_return=False)[1]
    if invalid or not unordered or not early_return:
        raise ValueError("crash invariant or its negative controls failed")
    return {
        "model": "exclusive previous two-phase primary; ordered writes; durable return",
        "slot_observations": len(stable),
        "invalid_slots": len(invalid),
        "invalid_without_ordering": len(unordered),
        "invalid_without_final_durability": len(early_return),
        "local": journal(False),
        "required_witness": journal(True),
        "media_round": media_round(),
    }


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
