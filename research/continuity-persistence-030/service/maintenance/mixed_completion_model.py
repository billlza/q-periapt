"""Check the coverage promised by one mixed-strength media completion on a single device."""

from enum import IntEnum
from itertools import product
import json


class Strength(IntEnum):
    ORDER = 1
    DURABLE = 2


CRASH_OBSERVATIONS = tuple(product((False, True), repeat=2))


def possible_images(pushed, command, success):
    # First bit: all the original writes survived. Second bit: a later selector survived.
    if not pushed or not success:
        return CRASH_OBSERVATIONS
    if command == Strength.DURABLE:
        return ((True, False), (True, True))
    return ((False, False), (True, False), (True, True))


def unsafe_returns(command, success, recipients, requirements, pushed):
    bad = []
    for i in sorted(recipients):
        states = possible_images(pushed[i], command, success)
        if not success or any(not data and (selector or requirements[i] == Strength.DURABLE)
                              for data, selector in states):
            bad.append(i)
    return bad


def check():
    # The command includes its own descriptor's push. Other callers have one of
    # four positions relative to the immutable snapshot, for either requirement.
    positions = ("ready", "pushed_not_enrolled", "late", "push_failed")
    members = tuple(product(positions, Strength))
    checked = 0
    mixed_rounds = 0
    controls = {}
    for count in range(4):
        for owner, pending in product(Strength, product(members, repeat=count)):
            requirements = [owner] + [need for _, need in pending]
            pushed = [True] + [position in {"ready", "pushed_not_enrolled"} for position, _ in pending]
            snapshot = {0} | {i for i, (position, _) in enumerate(pending, 1) if position == "ready"}
            requested = max(requirements[i] for i in snapshot)
            mixed_rounds += len({requirements[i] for i in snapshot}) == 2
            for success in (False, True):
                allowed = snapshot if success else set()
                if unsafe_returns(requested, success, allowed, requirements, pushed):
                    raise ValueError("a correctly formed round exposed an uncovered success")
                # Lost replies can only remove members from this set.
                checked += 1
                variants = {
                    "weak_command_for_durable_member": (owner, allowed),
                    "include_late_arrivals": (requested, allowed | {
                        i for i, (p, _) in enumerate(pending, 1) if success and p == "late"}),
                    "ignore_per_file_push_failure": (requested, allowed | {
                        i for i, (p, _) in enumerate(pending, 1) if success and p == "push_failed"}),
                    "release_success_on_media_error": (requested, snapshot),
                }
                for name, (command, recipients) in variants.items():
                    bad = unsafe_returns(command, success, recipients, requirements, pushed)
                    if bad and name not in controls:
                        controls[name] = {"owner": owner.name, "others": [[p, s.name] for p, s in pending],
                                          "command": command.name, "medium_reported_success": success,
                                          "uncovered_callers": bad}
    if len(controls) != 4 or mixed_rounds == 0:
        raise ValueError("missing a mixed round or negative control")
    return {"assumed_device": "one verified physical store", "maximum_callers_in_enumeration": 4,
            "checked_decisions": checked, "different_strength_snapshots": mixed_rounds,
            "uncovered_successes": 0, "negative_controls": controls}


if __name__ == "__main__":
    print(json.dumps(check(), indent=2, sort_keys=True))
