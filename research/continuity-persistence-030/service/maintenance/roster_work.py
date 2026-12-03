"""Count historical roster decodes and exact-input cache hits in four real service windows."""
import argparse
import json
from pathlib import Path
import shutil
from zipfile import ZipFile

import request_roster_service as service

HERE = Path(__file__).resolve().parent
ENGINE = Path("product/research/continuity-identity-candidate/src")
OBSERVER = Path("observer/tests/concurrent_service.rs")
COMPARE = service.prior.LINUX["COMPARE"]
MODES = {"control": "current-components", "candidate": "request-rosters"}
DESIGN = "count-roster-work"


def edit(path, old, new):
    text = path.read_text()
    service.require(text.count(old) == 1, f"unexpected counter insertion site in {path.name}")
    path.write_text(text.replace(old, new))


def instrument(arm):
    files = (ENGINE / "lib.rs", ENGINE / "identity.rs", ENGINE / "durable/rosters/decode_cache.rs", OBSERVER)
    before = {str(name): service.digest(arm / name) for name in files}
    edit(arm / files[0], "mod identity;", """mod identity;
use std::sync::atomic::{AtomicU64, Ordering};
static ROSTER_DECODES: AtomicU64 = AtomicU64::new(0);
static ROSTER_HITS: AtomicU64 = AtomicU64::new(0);
/// Aggregate historical decodes and exact-input memo hits for this diagnostic executable.
pub fn research_roster_counts() -> (u64, u64) {
    (ROSTER_DECODES.load(Ordering::Relaxed), ROSTER_HITS.load(Ordering::Relaxed))
}""")
    decode = "pub(crate) fn from_journal(bytes: &[u8]) -> Result<Self, Error> {"
    edit(arm / files[1], decode, decode + "\n        crate::ROSTER_DECODES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);")
    hit = "if let Some(roster) = cached {"
    edit(arm / files[2], hit, hit + "\n            crate::ROSTER_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);")
    observer = arm / OBSERVER
    mark = "let mark = Instant::now();\n        for tx in &commands {"
    edit(observer, mark, "let initial_rosters = p::research_roster_counts();\n        " + mark)
    end = "let duration = mark.elapsed().as_nanos();"
    edit(observer, end, end + "\n        let final_rosters = p::research_roster_counts();")
    fields = "            before,\n            end,\n"
    edit(observer, fields, fields + "            [final_rosters.0 - initial_rosters.0, final_rosters.1 - initial_rosters.1],\n")
    edit(observer, "let (elapsed, io, before, after) = timed?;", "let (elapsed, io, before, after, rosters) = timed?;")
    edit(observer, '"backend_io":io,', '"backend_io":io,"roster_counts":rosters,')
    return {str(n): {"before": before[str(n)], "after": service.digest(arm / n)} for n in files}


def stage(source, arms):
    selected = service.stage_sources(source, arms)
    manifest = arms / "SOURCES.json"
    original = service.digest(manifest)
    manifest.rename(arms / "original-selection.json")
    for mode, record in selected["arms"].items():
        record["counter_sources"] = instrument(arms / mode)
    selected["original_selection"] = original
    service.write(manifest, selected)
    return selected


def run(source, work, out):
    arms = work / "arms"
    selection = stage(source, arms)
    manifest = arms / "SOURCES.json"
    registration = service.read(HERE / "roster-count-inputs.json")
    service.require(service.digest(manifest) == registration["instrumented_inventory_sha256"], "different instrumented sources")
    shutil.copyfile(manifest, out / "SOURCES.json")
    compiler = out / "compiler"
    compiler.mkdir()
    service.prior.LINUX["build"](arms, work, selection, compiler)
    identities = {}
    for arm, mode in MODES.items():
        built = compiler / ("qual-" + mode)
        directory = out / ("qual-" + arm)
        directory.mkdir()
        identities[arm] = dict(service.read(built / "identity.json"), variant=arm)
        service.write(directory / "identity.json", identities[arm])
        shutil.copy2(built / "concurrent_service", directory / "concurrent_service")
    service.write(out / "inputs.json", identities)
    raw = work / "windows"
    COMPARE["COLLECT"]["run"](out, raw, "qualification", 1, [4])
    collect = COMPARE["READ"]["collect"]
    collect.__globals__["DESIGNS"][DESIGN] = ("qualification", 1, [4], "files")
    collect(out / "windows.zip", raw, DESIGN, out)
    service.write(out / "COUNTS.json", review(out))


def review(out):
    registration = service.read(HERE / "roster-count-inputs.json")
    inventory = out / "SOURCES.json"
    service.require(service.digest(inventory) == registration["instrumented_inventory_sha256"], "different diagnostic inventory")
    identities = service.read(out / "inputs.json")
    sources = service.read(inventory)
    rows = []
    with ZipFile(out / "windows.zip") as z:
        names = z.namelist()
        design = json.loads(z.read("design.json"))
        schedule = json.loads(z.read("schedule.json"))
        service.require(len(names) == len(set(names)) and z.testzip() is None and design["name"] == DESIGN
                        and design["binaries"] == identities and schedule == COMPARE["COLLECT"]["make_schedule"]("qualification", 1, [4]),
                        "different diagnostic workload")
        expected = {"schedule.json", "design.json"}
        for item in schedule:
            arm = item["variant"]
            identity = identities[arm]
            service.require(identity["variant"] == arm and identity["source_inventory"] == service.digest(inventory)
                            and all(identity[k] == v for k, v in sources["arms"][MODES[arm]].items()), "different instrumented arm")
            prefix = COMPARE["READ"]["tag"](item) + "/"
            run = json.loads(z.read(prefix + "run.json"))
            result = json.loads(z.read(prefix + "result.json"))
            service.require(all(run[k] == v for k, v in item.items()) and run["exit"] == 0
                            and run["test"] == "measure_concurrent_service" and run["binary_sha256"] == identity["binaries"]["concurrent_service"]
                            and b"1 passed; 0 failed; 0 ignored;" in z.read(prefix + "stdout") and not z.read(prefix + "stderr")
                            and result["profile"] == item["profile"] and result["lanes"] == 4, "incomplete or mislabelled execution")
            effects = COMPARE["READ"]["concurrent"](z, names, prefix, result, False, True)["effects"]
            actual_effects = {n for n in names if n.startswith(prefix + "effects/")}
            service.require(effects == len(actual_effects) == 96, "incomplete receiver readback")
            expected.update(prefix + name for name in ("run.json", "result.json", "stdout", "stderr"))
            expected.update(actual_effects)
            if item["profile"] == "witness":
                service.prior.READY["check_dispatch"](result, "grouped-advances")
            decodes, hits = result["roster_counts"]
            service.require(all(type(n) is int and n >= 0 for n in (decodes, hits)), "invalid work counter")
            rows.append(dict(profile=item["profile"], arm=MODES[arm], effects=effects, decodes=decodes, hits=hits))
        service.require(set(names) == expected, "unexpected diagnostic archive content")
    return {"effects": sum(row["effects"] for row in rows), "archive_sha256": service.digest(out / "windows.zip"), "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name, fields in (("run", ("source", "work", "out")), ("review", ("out",))):
        command = commands.add_parser(name)
        for field in fields:
            command.add_argument(field, type=Path)
    args = parser.parse_args()
    if args.action == "run":
        run(args.source.resolve(), args.work.resolve(), args.out.resolve())
    else:
        print(json.dumps(review(args.out.resolve()), indent=2, sort_keys=True))
