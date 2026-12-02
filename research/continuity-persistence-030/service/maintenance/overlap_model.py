"""Enumerate the results visible when an ordering command overlaps an already frozen durable round."""

from itertools import permutations, product
import json

from mixed_completion_model import possible_images, Strength


def schedules():
    # full_start announces the frozen selection. Its actual kernel call may start
    # on either side of order_start. A stale hint can also arrive after full_return.
    events = ("full_start", "full_result", "full_return", "order_start", "order_result", "order_return")
    for sequence in permutations(events):
        at = {event: index for index, event in enumerate(sequence)}
        if (at["full_start"] < at["full_result"] < at["full_return"]
                and at["full_start"] < at["order_start"] < at["order_result"] < at["order_return"]):
            yield sequence


def check():
    orderings = list(schedules())
    outcomes = ("ok", "io", "no_space")
    checked = 0
    counterexamples = {}
    for sequence, full, order in product(orderings, outcomes, outcomes):
        expected = {"full": full, "order": order}
        known, returned = {}, {}
        for event in sequence:
            command, phase = event.split("_")
            if phase == "result":
                known[command] = expected[command]
            elif phase == "return":
                if command not in known:
                    raise ValueError("returned before the responsible kernel command ended")
                returned[command] = known[command]
            for name, actual in returned.items():
                if known.get(name) != actual or actual != expected[name]:
                    raise ValueError("a caller received another command's outcome")
            checked += 1
            if (full != order and "order" in returned and "full" not in known
                    and "order_can_finish_first" not in counterexamples):
                counterexamples["order_can_finish_first"] = {
                    "prefix": list(sequence[:sequence.index(event) + 1]), "full": full, "order": order}
            if full != order and len(known) == 2:
                for name, other in (("full", "order"), ("order", "full")):
                    key = "use_" + other + "_outcome_for_" + name
                    if key not in counterexamples and expected[name] != "ok" and known[other] == "ok":
                        counterexamples[key] = {"full": full, "order": order,
                                                "wrong_success_for": name, "required_result": expected[name]}
    if len(counterexamples) != 3:
        raise ValueError("an independent completion control is missing")
    lost = (False, False)
    if lost not in possible_images(True, Strength.ORDER, True) or lost in possible_images(True, Strength.DURABLE, True):
        raise ValueError("the original order and durability assumptions have changed")
    counterexamples["use_order_as_durability"] = {"original_writes_survive": False, "later_selector_survives": False,
                                                  "ordering_return": "ok"}
    return {"admission": "one ordering caller after a frozen durable snapshot",
            "event_orders": len(orderings), "outcome_pairs": len(outcomes) ** 2, "checked_event_prefixes": checked,
            "observable_control_cases": counterexamples,
            "scope": "command ownership and exact returned errors; the mixed-round model supplies the storage assumptions"}


if __name__ == "__main__":
    print(json.dumps(check(), indent=2, sort_keys=True))
