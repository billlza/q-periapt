"""Reopen the fixed-base service measurements, signing clocks and installed upgrade records."""
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

import basepoint_phases as clocks
import basepoint_qualification as unit
import basepoint_service as service
import mixed_witness_replay as previous
import matrix_probe

HERE = Path(__file__).resolve().parent
ROOT = HERE/"evidence/20261203-p256-basepoint"
read, require, digest = service.read, service.require, service.digest
SCENARIOS = ("release-to-candidate-peer-release","release-to-candidate-peer-candidate","candidate-to-release-peer-release")


def cost(windows):
    result = {}
    for side in ("control","candidate"):
        for lanes in (1,4):
            selected = [w for w in windows if w["lanes"] == lanes and w["arm"] == side]
            effects = sum(w["effects"] for w in selected)
            require(len(selected)==2 and effects==48*lanes,"unexpected component sample")
            widths = []
            for width in range(4):
                stats = {}
                for key in clocks.STAGES:
                    ns = sum(w["widths"][width][key]["ns"] for w in selected)
                    calls = sum(w["widths"][width][key]["calls"] for w in selected)
                    stats[key] = {"calls":calls,"ns":ns,"us_per_call":ns/(calls*1e3) if calls else None}
                widths.append(stats)
            result[f"{side}-{lanes}"] = {"effects":effects,"widths":widths,
                "signing_ms_per_confirmation":sum(w["dispatch"]["ns"] for w in widths)/(effects*1e6),
                "handler_ms_per_confirmation":sum(w["handler_ns"] for w in selected)/(effects*1e6)}
    return result


def qualification(folder, corpus, native):
    q = read(folder/"QUALIFIED.json")
    require(q["source"] == service.SPEC["source"] and native in q["compiler"] and q["fmt"] == q["clippy"] == "passed"
            and q["original_hybrid_wires"] == 64 and q["wire_test_source"] == digest(HERE/"basepoint_wire_tests.rs")
            and q["wire_test_source"] == read(HERE/"basepoint-qualification-inputs.json")["qualified"], "different qualification")
    expected = q["arms"]
    require(set(expected) == {"control","candidate"} and expected["control"]["executable"] != expected["candidate"]["executable"],
            "missing independent qualification executables")
    with ZipFile(folder/"transcripts.zip") as logs:
        names = {"fmt.stdout","fmt.stderr","clippy.stdout","clippy.stderr"}
        for arm,v in expected.items():
            require(v["public_corpus"] == digest(corpus) and v["public_bytes"] == corpus.stat().st_size,
                    "different original signed bytes")
            cases = {k:n for k,n in unit.CASES.items() if arm=="candidate" or k.startswith("crypto::")}
            require(v["tests"] == cases,"different native tests")
            for name, number in cases.items():
                short = arm+"/"+name.rsplit("::",1)[-1]
                names.update((short+".stdout",short+".stderr"))
                stdout = logs.read(short+".stdout")
                require(f"test result: ok. {number} passed; 0 failed; 0 ignored;".encode() in stdout,
                        "incomplete real test "+name)
            names.update((arm+"/build.stdout",arm+"/build.stderr"))
            packages = {}
            for line in logs.read(arm+"/build.stdout").splitlines():
                row = json.loads(line)
                if row.get("reason")=="compiler-artifact" and row["target"]["name"] in service.SPEC["compiler_features"]:
                    packages[row["target"]["name"]] = sorted(row["features"])
            require(packages == v["features"],"different actual qualification features")
        require(sorted(logs.namelist()) == sorted(names) and not logs.read("fmt.stdout") and not logs.read("fmt.stderr")
                and b"Finished" in logs.read("clippy.stderr"),"different native tool results")
    delta=service.feature.ADDED
    require(expected["candidate"]["features"] == {k:sorted(v+([delta[k]] if k in delta else []))
            for k,v in expected["control"]["features"].items()}, "qualification changed another feature")
    return {"original":sum(expected["control"]["tests"].values()),"candidate":sum(expected["candidate"]["tests"].values())}


def upgraded(folder, product):
    from re import findall
    result = read(folder/"RESULTS.json")
    require(result["product_revision"] == product["candidate"] and result["isolated_cargo_target"]
            and result["binaries"]["release"] == product["release_consumer"]
            and result["binaries"]["release"] != result["binaries"]["candidate"]
            and set(result["mixed_version"]) == set(SCENARIOS) and result["maintenance_default"],"different upgrade cohort")
    with ZipFile(folder/"records.zip") as z:
        names = {"direct-media-tests.log"}
        for scenario in SCENARIOS:
            prefix = scenario+"/"
            names.update(prefix+n for n in ("original-outbox","restored-outbox","upgrade-original-context","upgrade-original-message",
                                            "public-reopen-result.json","writer.stdout","writer.stderr","reader.stdout","reader.stderr"))
            original = z.read(prefix+"original-outbox")
            value = json.loads(z.read(prefix+"public-reopen-result.json"))
            require(dict(value,original_wire_sha256=hashlib.sha256(original).hexdigest()) == result["mixed_version"][scenario]
                    and original and original == z.read(prefix+"restored-outbox")
                    and z.read(prefix+"upgrade-original-context").hex() == value["context"]
                    and z.read(prefix+"upgrade-original-message").hex() == value["message"]
                    and all(value[k] is True for k in ("original_context","exact_outbox","unknown_commit_reconciled",
                        "fresh_bootstrap_refused","independent_processes","enrollment_roster_refresh","injected_protocol_clock"))
                    and value["application_readbacks"] == 2, "different preserved session or outbox")
            effect = prefix+"application-"+value["message"]
            names.add(effect)
            require(z.read(effect) == bytes.fromhex(value["session"]+value["message"])
                    + b"original application commit before advertisement expiry","different durable recipient record")
            for name in ("writer","reader"):
                require(b"1 passed; 0 failed; 0 ignored;" in z.read(prefix+name+".stdout"),"missing upgrade process")
        require(len(result["controls"]) == len(set(result["controls"])) >= 19, "partial recovery case census")
        for index,name in enumerate(result["controls"]):
            leaf = f"control-{index}"
            names.update((leaf+".stdout",leaf+".stderr"))
            stdout = z.read(leaf+".stdout")
            require(name.encode() in stdout and b"1 passed; 0 failed; 0 ignored;" in stdout,"missing recovery case "+name)
        media = z.read("direct-media-tests.log")
        cuts = findall(r"\bOWNED_MEDIA_CUT ([a-z-]+) (old|new)\b",media.decode())
        require(len(cuts)==len(dict(cuts))==5 and dict(cuts)==result["direct_media_cuts"]
                and hashlib.sha256(media).hexdigest() == result["direct_media_tests_sha256"],"different physical-file cuts")
        require(sorted(z.namelist()) == sorted(names),"different public upgrade record census")
    return {"mixed_versions":len(SCENARIOS),"readbacks":6,"native_controls":len(result["controls"]),"sync_cuts":len(cuts)}


def operator(folder, product):
    native = read(folder/"NATIVE.json")
    runs = read(folder/"OUTCOMES.json")
    require(runs["deadline_seconds"] == 30 and runs["candidate_source"] == native["candidate_source"] == product["candidate"]
            and runs["control_source"] == native["control_source"] == product["mixed"], "different standalone comparison")
    for name,flag in service.feature.ADDED.items():
        require(flag in native["candidate_features"][name] and flag not in native["control_features"][name],
                "wrong operator provider")
    require(all(native["candidate_binaries"][k] != h for k,h in native["control_binaries"].items()),
            "identical standalone controls")
    with ZipFile(folder/"public.zip") as z:
        for label in ("first_candidate","control","candidate"):
            record = runs[label]
            read_log = lambda name: z.read(label+"/"+name)
            observed = lambda name: json.loads(read_log(name+".stdout"))
            require(record["outcome"] == "deadline" and record["command"] == "witness-cli-rekey"
                    and read_log("witness-cli-rekey.stderr").strip() == b"TimeoutError: connection invocation deadline"
                    and not read_log("witness-cli-rekey.stdout"),"different default rekey outcome")
            if label != "first_candidate":
                require(record["binaries"] == native[label+"_binaries"],"different measured command binaries")
                require(record["timings"] == [json.loads(v) for v in read_log("times.jsonl").splitlines()],
                        "different external command clocks")
                durations = [v for v in record["timings"] if v["command"] == "witness-cli-rekey"]
                require(len(durations)==1 and durations[0]["exit"]==1 and durations[0]["ns"] >= 30_000_000_000,
                        "missing default deadline observation")
            a,b = observed("witness-cli-next"),observed("witness-cli-lost-next")
            require(a["message"] != b["message"] and a["session"] == b["session"] == observed("witness-cli-connect")["session"]
                    and observed("witness-cli-connect") == observed("witness-cli-connect-reopen")
                    and observed("witness-cli-lost-status") == dict(b,status="Committed")
                    and observed("witness-cli-resume") == dict(b,consumption="Confirmed"),"different original retry")
            for name in ("witness-first.bin","witness-lost.bin"):
                require(read_log(name)==b"required witness original delivery" and
                        hashlib.sha256(read_log(name)).hexdigest()==record["durable_readbacks"][name],"missing original delivery")
            require(observed("witness-init") == observed("witness-original-pin")
                    and json.loads(read_log("witness-key-hashes-before.json")) == json.loads(read_log("keys-after.json")),
                    "different original witness")
            for name in ("witness-native-service","witness-reopened"):
                start,stop = map(json.loads,read_log(name+".stdout").splitlines())
                stats = stop["stats"]
                require(start["service"]=="Listening" and stop["service"]=="Stopped" and not read_log(name+".stderr")
                        and stats==record[name] and stats["operation_errors"]==0 and stats["completed_responses"]>0,
                        "different native process outcome")
        trace = runs["control"]["stack_at_failure"]
        require(trace==json.loads(z.read("control/rekey-failure.json"))
                and [v["function"] for v in trace][-3:]==["_admit","now","check"]
                and any(v["function"]=="complete_rekey" for v in trace),"different deadline detection point")
        retry = json.loads(z.read("reconciliation/RESULT.json"))
        require(retry["candidate"]==product["candidate"] and retry["default_seconds"]==30 and retry["original_keys_retained"]
                and retry["original_session"]==json.loads(z.read("first_candidate/witness-cli-connect.stdout"))["session"],
                "different original session during reconciliation")
        if retry["exit"]==0:
            result=json.loads(z.read("reconciliation/retry.stdout"))
            require(result==retry["result"] and result["session"]==retry["original_session"] and result["epoch"]==1
                    and not z.read("reconciliation/retry.stderr"),"different reconciled epoch")
        else:
            require(not z.read("reconciliation/retry.stdout")
                    and z.read("reconciliation/retry.stderr").decode().strip()==retry["result"]["error"],
                    "unreported retry failure")
        progression=[]
        for prefix in ("continued","second-retry"):
            if prefix+"/RESULT.json" not in z.namelist():
                continue
            tail=json.loads(z.read(prefix+"/RESULT.json"))
            require(retry["exit"]==0 and tail["session"]==retry["original_session"]
                    and tail["original_keys_retained"],"different continued session")
            if tail["completed"]:
                epoch=json.loads(z.read(prefix+"/second-rekey.stdout"))
                require(epoch["epoch"]==2 and 0<=epoch["exchanges"]<=2
                        and json.loads(z.read(prefix+"/reverse-delivery.stdout"))=={"consumption":"Confirmed"}
                        and z.read(prefix+"/reverse.bin")==b"native required witness epoch two",
                        "missing reverse application readback")
            else:
                require(bool(tail["failure"]) and any(v["exit"]!=0 for v in tail["steps"]),"unreported continuation failure")
            progression.append({"attempt":prefix,"completed":tail["completed"],"failure":tail["failure"]})
    return {"candidate_completed_on_first_invocation":0,"candidate_trials":2,"predecessor_first_invocation":"deadline",
            "durable_readbacks_before_deadline_per_trial":2,"original_retry_exit":retry["exit"],
            "original_retry_epoch":retry["result"].get("epoch"),"continued_bidirectional":any(t["completed"] for t in progression),
            "continuation":progression}


def replay(root=ROOT):
    frozen = read(HERE/"basepoint-cohorts.json")
    lab = read(root/"STUDY.json")
    require(lab["source"] == service.SPEC["source"] and lab["cohorts"] == digest(HERE/"basepoint-cohorts.json")
            and lab["design"] == service.DESIGN, "different preregistration")
    timed, gates = 0, {}
    for tag in ("linux","linux-repeat","mac"):
        folder = root/tag
        record = previous.check_inventory(folder)
        job = lab["jobs"].get(tag)
        summary = service.review(folder,frozen)
        previous.environment(folder,summary["host"],job,service.LABELS)
        previous.compare_raw_times(folder,summary["rows"])
        require(summary == read(folder/"SUMMARY.json"),"different paired throughput or offer latency")
        if tag != "mac":
            previous.slurm(record["slurm"],job,128)
            previous.slurm(record["build_slurm"],lab["jobs"]["build"],128)
            require(job == read(folder/"COMPLETED.json")["job"] and lab["jobs"]["build"] == read(folder/"BUILD_ENVIRONMENT.json")["job"],
                    "different timing/build allocation")
        elif (folder/"RESUMED.json").is_file():
            resumed=read(folder/"RESUMED.json")
            require(resumed["valid_prefix"] == ["mixed/offered","mixed/throughput"]
                    and list(resumed["partial_files"])==["021/offered"] and "AC Power" in resumed["resumed_on"]["power"]
                    and resumed["resumed_on"]["time"] < read(folder/"021/offered-environment.json")["before"]["time"],
                    "different AC resumption")
        timed += summary["effects"]
        gates[tag]={r["control_name"]+"/"+r["profile"]:r["decision"]["gate"] for r in summary["rows"]}
    data = root/"clocks"
    previous.slurm(previous.check_inventory(data)["slurm"],lab["jobs"]["clocks"],128)
    diagnostic = clocks.review(data)
    require(diagnostic == read(data/"CLOCKS.json") and cost(diagnostic["windows"]) == read(data/"COST.json")
            and diagnostic["effects"] == 480,"different component accounting")
    corpus = root/"qualification/public-wires.bin"
    peer = read(root/"qualification/PEER.json")
    require(peer["verified"]==64 and peer["rejected"]==192 and peer["keys"]==4 and peer["public_sha256"]==digest(corpus)
            and peer["cryptography"]=="50.0.0","different independent signed corpus")
    tests = {}
    for tag,target in (("linux","x86_64-unknown-linux-gnu"),("mac","aarch64-apple-darwin")):
        folder=root/"qualification"/tag
        record=previous.check_inventory(folder)
        if tag=="linux":previous.slurm(record["slurm"],lab["jobs"]["unit"],128)
        tests[tag]=qualification(folder,corpus,target)
    folder=root/"upgrade"
    require(previous.check_inventory(folder)["compiled_provider"] == service.feature.expected_features(True),
            "different provider in the native upgrade consumer")
    product=read(root/"PRODUCT.json")
    with ZipFile(root/"product-patches.zip") as source:
        require(source.namelist()==["product.patch"] and product["base"]==service.SPEC["source"]
                and product["manifests"]==service.SPEC["manifests"]
                and product["patch_sha256"]==hashlib.sha256(source.read("product.patch")).hexdigest(),"different product source")
    matrix=root/"matrix"
    previous.slurm(previous.check_inventory(matrix)["slurm"],lab["jobs"]["matrix"],128)
    profile=matrix_probe.review(matrix)
    require(profile==read(matrix/"MATRIX.json") and profile["signatures"]==512,"different matrix cost")
    previous.check_inventory(root/"operator")
    evaluation=operator(root/"operator",product)
    require(evaluation==read(root/"operator/EVALUATION.json"),"default CLI outcome changed")
    return {"timed_effects":timed,"clock_effects":diagnostic["effects"],"tests":tests,"peer_verified":peer["verified"],
            "upgrade":upgraded(folder,product),"operator":evaluation,"isolated_signatures":profile["signatures"],"gates":gates}


if __name__=="__main__":
    print(json.dumps(replay(),indent=2,sort_keys=True))
