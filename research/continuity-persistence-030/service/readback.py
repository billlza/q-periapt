"""Read back durable effects, raw intervals and differential probes from the matched service experiment."""

import argparse
import hashlib
import json
import re
import runpy
import statistics
import tempfile
import zipfile
from collections import defaultdict
from copy import deepcopy
from pathlib import Path

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / "baseline_readback.py"))
STAGES = ("intent", "compact", "restore", "reserve", "apply", "advance", "seal", "open", "head", "release")


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dump(value):
    return json.dumps(value, sort_keys=True, indent=2) + "\n"


def read_json(data, label):
    return base["parse_strict_json_bytes"](data, label=label)


DESIGNS = {
    name: (spec["mode"], spec["blocks"], spec["lanes"], spec["application_store"])
    for name, spec in read_json((HERE / "designs.json").read_bytes(), "registered designs").items()
}
schedule_for = runpy.run_path(str(HERE / "collect.py"))["make_schedule"]


def product_revision(design):
    prefix = design.partition("-")[0]
    keys = {
        "latest": "revision",
        "final": "final_revision",
        "merged": "merged_revision",
        "ordered": "merged_revision",
        "grouped": "merged_revision",
    }
    if prefix not in keys:
        return None
    selected = read_json((HERE / "dependencies/source.json").read_bytes(), "candidate revision")
    return selected[keys[prefix]]


def tag(row):
    return f"{row['block']}-{row['profile']}-{row['lanes']}-{row['variant']}"


def collect(path, source, design, binaries):
    schedule = json.loads((source / "schedule.json").read_bytes())
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as z:
        mode, blocks, lanes, sink = DESIGNS[design]
        require(schedule == schedule_for(mode, blocks, lanes), "order differs from registered design")
        bind = {}
        for v in sorted({row["variant"] for row in schedule}):
            where = binaries / (("diag-" if mode in ("diagnostic", "attribution") else "qual-") + v)
            item = json.loads((where / "identity.json").read_bytes())
            require(
                item["variant"] == v
                and item.get("sink", "files") == sink
                and all(sha((where / name).read_bytes()) == h for name, h in item["binaries"].items()),
                "actual measurement executable or effect adapter differs",
            )
            bind[v] = item
        z.writestr("design.json", dump({"name": design, "binaries": bind}))
        z.write(source / "schedule.json", "schedule.json")
        for row in schedule:
            folder = source / tag(row)
            prefix = folder.name + "/"
            for name in ("run.json", "stdout", "stderr", "result.json"):
                z.write(folder / name, prefix + name)
            lanes = row["lanes"]
            for i in range(max(lanes, 1)):
                root = folder / "private"
                if lanes:
                    root = root / f"lane-{i}"
                for file in sorted((root / "responder/measured-effects").iterdir()):
                    require(
                        re.fullmatch("[0-9a-f]{64}", file.name) and file.is_file() and not file.is_symlink(),
                        "unexpected application effect",
                    )
                    z.write(file, prefix + f"effects/{i}/" + file.name)


def effect_records(z, names, prefix):
    return {p[len(prefix) :]: z.read(p) for p in names if p.startswith(prefix)}


def serial(z, names, pre, result, stdout, historical, variant, diagnostic, merged=False):
    def records(mark):
        return [read_json(s, mark.decode()) for s in re.findall(mark + rb" (.+)$", stdout, re.MULTILINE)]

    spans = records(b"OPERATION_RESOURCE_SPAN")
    phases = records(b"OPERATION_RESOURCE_PHASE")
    files = effect_records(z, names, pre + "effects/0/")
    args = "lifecycle", result, spans, phases, files, None
    historical["validate"](*args)
    require(len(files) == 49, "serial effect inventory")
    controls = len(historical["negative_controls"](*args))
    wanted = [
        s
        for s in spans
        if s["operation"] == "send_confirmed"
        and s["outcome"]["epoch"] == 1
        and s["outcome"]["payload_bytes"] == 1024
        and s["outcome"]["associated_data_bytes"] == 32
    ]
    raw_probes = records(b"SERVICE_PROBE")
    probes = {v["index"]: v for v in raw_probes}
    require(
        len(wanted) == 8 and len(raw_probes) == len(probes) == (48 if diagnostic else 0),
        "incomplete latency/probe sample",
    )
    timing = []
    for s in wanted:
        before, after = s["witness_before"], s["witness_after"]
        x = {
            "ns": s["elapsed_ns"],
            "cpu_ns": (s["cpu_user_us"] + s["cpu_system_us"]) * 1000,
            "app_ns": s["outcome"]["peer"]["application_ns"],
            "witness_requests": after["requests"] - before["requests"],
            "witness_ns": after["handle_ns"] - before["handle_ns"],
            "witness_bytes": after["framed_bytes"] - before["framed_bytes"],
        }
        if probes:
            v = probes[s["outcome"]["index"]]
            require(
                v["elapsed_ns"] == x["ns"] and v["epoch"] == 1 and v["bytes"] == 1024, "probe clock mismatch"
            )
            x["stages"] = {
                name: {"calls": a, "ns": b} for name, (a, b) in zip(STAGES, v["stages"], strict=True)
            }
            x["redb"] = dict(zip(("write_bytes", "writes", "syncs", "sync_ns"), v["redb"], strict=True))
            require(
                all(x["stages"][n]["calls"] == 5 for n in ("reserve", "apply", "advance")),
                "changed prepare or apply boundaries",
            )
            require(
                x["stages"]["compact"]["calls"] == (5 if variant in ("shadow", "delta") else 0)
                and x["stages"]["restore"]["calls"] == 0
                and x["redb"]["syncs"] == (30 if result["profile"] == "witness" else 20),
                "unexpected compaction, recovery or durability work",
            )
        expected_requests = 17 if merged else 22
        witnessed = result["profile"] == "witness"
        require(
            x["witness_requests"] == (expected_requests if witnessed else 0),
            "changed per-delivery Witness work",
        )
        if merged and witnessed:
            commands = result["witness"]["rows"][before["requests"] : after["requests"]]
            tags = [(cmd["request_tag"], cmd["reply_tag"]) for cmd in commands]
            query, advance = (1, 1), (2, 2)
            require(
                tags
                == [
                    query,
                    advance,
                    query,
                    advance,
                    query,
                    query,
                    advance,
                    query,
                    query,
                    advance,
                    query,
                    query,
                    query,
                    query,
                    advance,
                    query,
                    query,
                ],
                "missing original Advance or fresh post-commit observation",
            )
        timing.append(x)
    (whole,) = [p for p in phases if p["phase"] == "ordinary-workload"]
    return {
        "ordinary_ns": whole["elapsed_ns"],
        "ordinary_deliveries": whole["confirmed_deliveries"],
        "samples": timing,
        "latency_median_ns": statistics.median(x["ns"] for x in timing),
        "effects": len(files),
        "negative_controls": controls,
    }


def shared_callers(workload):
    rows = workload["rows"]
    require(sorted(row["ticket"] for row in rows) == list(range(24)), "incomplete caller admissions")
    by_ticket = {row["ticket"]: row for row in rows}
    require(
        max(by_ticket[t]["offered_ns"] for t in range(4)) <= rows[0]["service_started_ns"],
        "four initial callers were not concurrent",
    )
    previous = 0
    for row in rows:
        start, finish = row["service_started_ns"], row["service_finished_ns"]
        require(
            previous <= start
            and 0 <= row["offered_ns"] <= start < finish <= row["confirmed_ns"] <= workload["lane_ns"]
            and row["caller_message_id"] == row["id"],
            "caller confirmation differs",
        )
        previous = finish
        ticket = row["ticket"]
        if ticket >= 4:
            require(
                by_ticket[ticket - 4]["confirmed_ns"] <= row["offered_ns"], "caller exceeded its admission"
            )


def concurrent(z, names, pre, r, shared=False, merged=False, ordered=False, grouped=False):
    lanes = r["lanes"]
    n = r["messages_per_lane"]
    elapsed = r["elapsed_ns"]
    require(
        r["completed"] is True and n == 24 and r["confirmed"] == n * lanes and elapsed > 0,
        "incomplete concurrent window",
    )
    require(
        [a["lane"] for a in r["workloads"]] == list(range(lanes))
        and len({a["session"] for a in r["workloads"]}) == lanes,
        "lane/session identity",
    )
    all_ids = set()
    offered_ns = []
    queue_ns = []
    require(
        (r.get("topology") == "single-installed-pair" and r.get("callers") == 4 and lanes == 1)
        if shared
        else "callers" not in r and "topology" not in r,
        "incorrect service topology",
    )
    for workload in r["workloads"]:
        lane = workload["lane"]
        files = effect_records(z, names, pre + f"effects/{lane}/")
        session = bytes.fromhex(workload["session"])
        require(
            len(files) == n
            and workload["confirmed"] == n
            and workload["server"]["closed"]
            and workload["server"]["calls"] == workload["server"]["effects"] == n,
            "missing receiver callback/effect",
        )
        require(
            workload["rekey_ns"] > 0 and 0 < workload["lane_ns"] <= elapsed and len(workload["rows"]) == n,
            "bad interval",
        )
        prev = 0
        if shared:
            shared_callers(workload)
        for i, row in enumerate(workload["rows"]):
            ident = row["id"]
            key = bytes.fromhex(ident)
            epoch = int(i >= n // 2)
            size, ad = [(64, 0), (1024, 32), (16384, 1024)][i % 3]
            seed = lane * 31 + i
            if shared:
                size, ad, seed = 1024, 32, 31 * row["ticket"] + 1
            require(
                len(key) == 32
                and len(session) == 32
                and key not in all_ids
                and row["index"] == i
                and row["epoch"] == epoch
                and int.from_bytes(key[:8], "big") == epoch
                and int.from_bytes(key[8:16], "big") == i % (n // 2),
                "unexpected original message ID",
            )
            require(
                (row["payload"], row["ad"]) == (size, ad)
                and (shared or prev <= row["offered_ns"])
                and 0 <= row["offered_ns"] < row["confirmed_ns"] <= workload["lane_ns"],
                "incorrect serial lane",
            )
            require(
                files[ident] == session + key + bytes((seed + j) % 251 for j in range(size)),
                "incorrect committed application effect",
            )
            all_ids.add(key)
            prev = row["confirmed_ns"]
            if epoch == 1 and size == 1024:
                offered_ns.append(row["confirmed_ns"] - row["offered_ns"])
                if shared:
                    queue_ns.append(row["service_started_ns"] - row["offered_ns"])
    before, after = r["witness_before"], r["witness_after"]
    witness_requests = after["requests"] - before["requests"]
    framed = after["framed_bytes"] - before["framed_bytes"]
    per_lane = 643 - 5 * n if merged else 643
    require(
        witness_requests == (per_lane * lanes if r["profile"] == "witness" else 0)
        and framed == witness_requests * 7341,
        "Witness service work changed",
    )
    io = r["backend_io"]
    require(
        len(io) == (8 if grouped else 5 if ordered else 4) and all(type(i) is int and i > 0 for i in io[:4]),
        "invalid backend measurements",
    )
    if ordered:
        require(
            type(io[4]) is int and 0 < io[4] <= io[2] // 2,
            "a storage ordering barrier lacks its durable completion",
        )
    if grouped:
        media_requests, pushes, drains = io[5:]
        require(
            all(type(k) is int for k in io[5:])
            and media_requests >= io[2] - io[4]
            and 0 < drains <= media_requests
            and 0 <= media_requests - drains <= pushes <= media_requests,
            "uncounted or premature media drain",
        )
    return {
        "confirmed": r["confirmed"],
        "elapsed_ns": elapsed,
        "effects": len(all_ids),
        "witness_requests": witness_requests,
        "witness_bytes": framed,
        "backend_io": io,
        "offered_ns": offered_ns,
        "queue_ns": queue_ns,
        "application_ns": sum(w["server"]["application_ns"] for w in r["workloads"]),
    }


def changed_concurrent_records(
    z, names, pre, result, shared=False, merged=False, ordered=False, grouped=False
):
    """Six changes to public observations must be detected before accepting gates."""
    cases = []

    def reject(test, description):
        try:
            concurrent(z, names, pre, test, shared, merged, ordered, grouped)
        except (ValueError, KeyError):
            cases.append(description)
            return
        raise ValueError("accepted altered evidence: " + description)

    r = deepcopy(result)
    r["elapsed_ns"] = 1
    reject(r, "truncated service interval")
    r = deepcopy(result)
    r["confirmed"] -= 1
    reject(r, "partial completion")
    r = deepcopy(result)
    r["workloads"][0]["server"]["effects"] -= 1
    reject(r, "missing receiver effect")
    r = deepcopy(result)
    r["workloads"][0]["rows"][-1]["id"] = r["workloads"][0]["rows"][-2]["id"]
    reject(r, "repeated delivery identity")
    r = deepcopy(result)
    r["workloads"][0]["session"] = "00" * 32
    reject(r, "changed receiver session")
    r = deepcopy(result)
    r["witness_after"]["requests"] += 1
    reject(r, "different Witness work")
    if shared:
        r = deepcopy(result)
        r["workloads"][0]["rows"][0]["caller_message_id"] = "00" * 32
        reject(r, "reply sent to a different caller")
    return cases


def med(rows, key):
    if isinstance(key, tuple):
        return statistics.median(x[key[0]][key[1]][key[2]] for x in rows)
    return statistics.median(x[key] for x in rows)


def summarize(group, design):
    if design.partition("-")[0] in ("latest", "final", "merged", "ordered", "grouped"):
        design = design.partition("-")[2]
    shared = design in ("shared-owner", "shared")
    out = {}
    for (lanes, profile), variants in sorted(group.items()):
        label = f"{profile}-" + ("shared-4" if shared else ("serial" if lanes == 0 else f"C{lanes}"))
        stats = {}
        for v, blocks in variants.items():
            rows = list(blocks.values())
            if lanes == 0:
                ss = [s for b in rows for s in b["samples"]]
                data = {
                    "ordinary_deliveries_per_second": sum(x["ordinary_deliveries"] for x in rows)
                    * 1e9
                    / sum(x["ordinary_ns"] for x in rows),
                    "n": len(ss),
                    "median_ms": med(ss, "ns") / 1e6,
                    "per_block_ms": [b["latency_median_ns"] / 1e6 for b in rows],
                    "application_ms": med(ss, "app_ns") / 1e6,
                    "cpu_ms": med(ss, "cpu_ns") / 1e6,
                    "witness_handle_ms": med(ss, "witness_ns") / 1e6,
                    "witness_requests": med(ss, "witness_requests"),
                }
                if "stages" in ss[0]:
                    data["stages"] = {
                        n: {
                            "median_calls": med(ss, ("stages", n, "calls")),
                            "median_ms": med(ss, ("stages", n, "ns")) / 1e6,
                        }
                        for n in STAGES
                    }
                    data["redb"] = {k: statistics.median(x["redb"][k] for x in ss) for k in ss[0]["redb"]}
            else:
                offered = [lat for x in rows for lat in x["offered_ns"]]
                require(
                    len(offered) == len(rows) * (12 if shared else 4) * lanes,
                    "missing application-offer samples",
                )
                data = {
                    "confirmed": sum(x["confirmed"] for x in rows),
                    "per_block_per_s": [x["confirmed"] * 1e9 / x["elapsed_ns"] for x in rows],
                    "confirmed_per_second": sum(x["confirmed"] for x in rows)
                    * 1e9
                    / sum(x["elapsed_ns"] for x in rows),
                    "offered_1k_epoch1_median_ms": statistics.median(offered) / 1e6,
                    "offered_1k_per_block_ms": [statistics.median(x["offered_ns"]) / 1e6 for x in rows],
                    "offered_1k_samples": len(offered),
                    "backend_syncs_per_window": [x["backend_io"][2] for x in rows],
                    "total_sync_ms_per_confirmation": sum(x["backend_io"][3] for x in rows)
                    / sum(x["confirmed"] for x in rows)
                    / 1e6,
                    "sum_application_ms_per_confirmation": sum(x["application_ns"] for x in rows)
                    / sum(x["confirmed"] for x in rows)
                    / 1e6,
                    "signed_witness_requests_per_window": [x["witness_requests"] for x in rows],
                }
                if shared:
                    data["epoch1_median_queue_ms"] = (
                        statistics.median(q for x in rows for q in x["queue_ns"]) / 1e6
                    )
                if len(rows[0]["backend_io"]) >= 5:
                    data["ordering_barriers_per_window"] = [x["backend_io"][4] for x in rows]
                    data["durable_syncs_per_window"] = [x["backend_io"][2] - x["backend_io"][4] for x in rows]
                if len(rows[0]["backend_io"]) == 8:
                    data["media_completion_requests"] = [x["backend_io"][5] for x in rows]
                    data["contended_file_pushes"] = [x["backend_io"][6] for x in rows]
                    data["physical_media_drains"] = [x["backend_io"][7] for x in rows]
            stats[v] = data
        key = "median_ms" if lanes == 0 else "confirmed_per_second"
        block_key = "per_block_ms" if lanes == 0 else "per_block_per_s"
        if "shadow" in stats:
            same_counts = ("writes", "syncs")
            for name in ("shadow", "delta"):
                require(
                    all(stats["control"]["redb"][k] == stats[name]["redb"][k] for k in same_counts),
                    "different durable operations in attribution arms",
                )
            require(
                stats["control"]["redb"]["write_bytes"] == stats["shadow"]["redb"]["write_bytes"]
                and stats["delta"]["redb"]["write_bytes"] < stats["shadow"]["redb"]["write_bytes"],
                "shadow does not isolate stored bytes",
            )
            contrasts = {}
            for a, b in (("shadow", "control"), ("delta", "shadow")):
                diff = [x - y for x, y in zip(stats[a][block_key], stats[b][block_key], strict=True)]
                contrasts[a + "_minus_" + b] = {
                    "paired_block_difference_ms": diff,
                    "median_paired_difference_ms": statistics.median(diff),
                }
            stats["attribution"] = contrasts
        alternates = [("uncached", "candidate"), ("signer", "control"), ("roster", "control")]
        contrasts = {}
        for arm, reference in alternates:
            if arm in stats:
                baseline, treatment = stats[reference], stats[arm]
                contrasts[arm + "_over_" + reference] = {
                    "pooled_ratio": treatment[key] / baseline[key],
                    "block_ratios": [
                        x / y for x, y in zip(treatment[block_key], baseline[block_key], strict=True)
                    ],
                }
        if contrasts:
            stats["sensitivity_ratios"] = contrasts
        if "candidate" in stats and "control" in stats:
            c = stats["control"]
            t = stats["candidate"]
            ratios = [a / b for a, b in zip(t[block_key], c[block_key], strict=True)]
            total = t[key] / c[key]
            count = sum(x <= 0.70 if not lanes else x >= 2 for x in ratios)
            stats["paired"] = {
                "pooled_ratio": total,
                "block_ratios": ratios,
                "blocks_meeting_target": count,
                "gate": (count >= 7 and (total <= 0.7 if not lanes else total >= 2))
                if len(ratios) == 8 and (design == "primary" or shared)
                else None,
            }
            if len(ratios) == 8:
                # One-sided nonparametric bound on the median paired ratio, coverage 247/256.
                stats["paired"]["one_sided_bound"] = sorted(ratios)[6 if not lanes else 1]
            if lanes == 1:
                ratios = [
                    a / b
                    for a, b in zip(t["offered_1k_per_block_ms"], c["offered_1k_per_block_ms"], strict=True)
                ]
                total = t["offered_1k_epoch1_median_ms"] / c["offered_1k_epoch1_median_ms"]
                count = sum(r <= 0.70 for r in ratios)
                stats["offered_latency_comparison"] = {
                    "pooled_ratio": total,
                    "block_ratios": ratios,
                    "blocks_meeting_target": count,
                    "gate": (len(ratios) == 8 and count >= 7 and total <= 0.70)
                    if design == "offered"
                    else None,
                }
        out[label] = stats
    return out


def verify(archive):
    require(sha(base["REFERENCE"].read_bytes()) == base["REFERENCE_SHA"], "historical validator changed")
    groups = defaultdict(lambda: defaultdict(dict))
    controls = effects = 0
    concurrent_controls = {}
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(archive) as z:
        historical = base["validators"](Path(tmp))
        names = z.namelist()
        require(z.testzip() is None and len(names) == len(set(names)), "invalid public archive")
        schedule = read_json(z.read("schedule.json"), "schedule")
        expected = {"schedule.json", "design.json"}
        identities = defaultdict(dict)
        design = read_json(z.read("design.json"), "design")
        mode, blocks, lanes, sink = DESIGNS[design["name"]]
        require(schedule == schedule_for(mode, blocks, lanes), "unexpected or incomplete registered schedule")
        environment = read_json((HERE / "environment.json").read_bytes(), "environment")
        lock = (
            environment["mailbox_observer_lock"]
            if sink == "mailbox"
            else environment["release_snapshot"]["Cargo.lock"]
        )
        build_mode = (
            "shared"
            if mode == "shared"
            else ("diagnostic" if mode in ("diagnostic", "attribution") else "qualification")
        )
        revision = product_revision(design["name"])
        locks = {v: lock for v in design["binaries"]}
        if revision:
            original_lock = (HERE / "dependencies/observer.lock").read_bytes()
            if design["name"].startswith(("ordered-", "grouped-")):
                ordered = runpy.run_path(str(HERE / "ordered.py"))
                original_lock = ordered["lock_bytes"](original_lock)
                ids = design["binaries"]["candidate"]
                pins = read_json(
                    (HERE / "dependencies/coalescing-sources.json").read_bytes(), "storage source pins"
                )
                family = design["name"].partition("-")[0]
                require(
                    ids["storage_adapter_sha256"] == pins[family]["storage_adapter_sha256"],
                    "different storage adapter",
                )
                if family == "grouped":
                    require(
                        ids["media_group_sources"] == pins[family]["media_group_sources"],
                        "different same-device scheduler",
                    )
                require(
                    design["binaries"]["candidate"]["ordered_redb_patch_sha256"]
                    == sha(ordered["patch_bytes"]()),
                    "different ordered-storage implementation",
                )
            locks["candidate"] = sha(original_lock)
            require(
                design["binaries"]["candidate"].get("product_revision") == revision,
                "different dependency-updated product revision",
            )
        require(
            set(design["binaries"]) == {r["variant"] for r in schedule}
            and all(
                b["variant"] == v
                and b["release_lock"] == locks[v]
                and b["rustc"] == environment["rustc"].splitlines()[0]
                and b["mode"] == build_mode
                for v, b in design["binaries"].items()
            ),
            "different engine, dependency lock or compiler",
        )
        for row in schedule:
            pre = tag(row) + "/"
            run = read_json(z.read(pre + "run.json"), pre + "run")
            result = read_json(z.read(pre + "result.json"), pre + "result")
            stdout = z.read(pre + "stdout")
            require(
                all(run[k] == v for k, v in row.items())
                and run["exit"] == 0
                and result["profile"] == row["profile"]
                and b"1 passed; 0 failed; 0 ignored;" in stdout
                and not z.read(pre + "stderr"),
                "failed or changed run",
            )
            lane = row["lanes"]
            require(result.get("lanes", 0) == lane, "effective lane count differs from the schedule")
            block = row["block"]
            variant = row["variant"]
            profile = row["profile"]
            for k in ("run.json", "result.json", "stdout", "stderr"):
                expected.add(pre + k)
            effect_set = {n for n in names if n.startswith(pre + "effects/")}
            expected.update(effect_set)
            require(
                all(re.fullmatch(re.escape(pre) + r"effects/[0-9]+/[0-9a-f]{64}", n) for n in effect_set),
                "non-effect file",
            )
            ident = identities[variant].setdefault(run["test"], run["binary_sha256"])
            binary = "journal_lifecycle" if lane == 0 else "concurrent_service"
            expected_case = "measure_installed_lifecycle" if lane == 0 else "measure_concurrent_service"
            require(
                run["test"] == expected_case
                and design["binaries"][variant]["binaries"][binary] == ident
                and design["binaries"][variant].get("sink", "files") == sink,
                "unbound test or binary",
            )
            require(ident == run["binary_sha256"] and re.fullmatch("[0-9a-f]{64}", ident), "binary changed")
            merged = variant == "candidate" and design["name"].startswith(("ordered-", "merged-", "grouped-"))
            ordered = variant == "candidate" and design["name"].startswith(("ordered-", "grouped-"))
            grouped = variant == "candidate" and design["name"].startswith("grouped-")
            data = (
                concurrent(z, names, pre, result, mode == "shared", merged, ordered, grouped)
                if lane
                else serial(
                    z,
                    names,
                    pre,
                    result,
                    stdout,
                    historical,
                    variant,
                    mode in ("diagnostic", "attribution"),
                    merged,
                )
            )
            if lane and profile not in concurrent_controls:
                concurrent_controls[profile] = changed_concurrent_records(
                    z, names, pre, result, mode == "shared", merged, ordered, grouped
                )
            target = groups[(lane, profile)][variant]
            require(
                block not in target and len(effect_set) == data["effects"], "repeated or mismatched cohort"
            )
            target[block] = data
            effects += data["effects"]
            controls += data.get("negative_controls", 0)
        require(set(names) == expected, "unexpected public evidence files")
        for variants in groups.values():
            n = len(next(iter(variants.values())))
            require(all(sorted(rows) == list(range(n)) for rows in variants.values()), "unmatched blocks")
    report = {
        "design": design["name"],
        "archive_sha256": sha(archive.read_bytes()),
        "cohorts": len(schedule),
        "physical_effect_records": effects,
        "historical_changed_record_controls": controls,
        "binaries": dict(identities),
        "groups": summarize(groups, design["name"]),
    }
    if concurrent_controls:
        report["concurrent_changed_record_controls"] = concurrent_controls
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--collect", type=Path)
    p.add_argument("--design", choices=tuple(DESIGNS))
    p.add_argument("--binaries", type=Path)
    a = p.parse_args()
    if a.collect:
        if not a.design or not a.binaries:
            p.error("collection requires the registered design and binary directory")
        collect(a.archive, a.collect, a.design, a.binaries)
    print(dump(verify(a.archive)), end="")
