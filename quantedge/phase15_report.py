"""Consolidated offline research engineering packet. No economic evaluation."""
import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from . import point_in_time_fixture as pit
from . import fixture_event_replay as replay
from . import fixture_liquidity as liquidity
from . import fixture_temporal_validation as temporal
from . import prospective_acceptance as prospective
from .experiment_registry import canonical,digest
from .admission import require_open,protect_dates
from .prospective_design import candidate
from .prospective_execution import contract as execution_contract
from deployment.protocol_review import load,inspect

CLASS="PHASE15_RESEARCH_ENGINEERING_PACKET_ONLY"
LIMIT=2*1024*1024

def require(ok,message):
    if not ok:raise ValueError(message)

def sealed(body):
    return dict(body,sha256=digest(body))

def authority(row):
    for key,value in pit.AUTHORITY.items():
        require(type(row.get(key)) is type(value) and row[key]==value,
                "activity or authority mismatch: "+key)

def build_replays():
    results={}
    with TemporaryDirectory(prefix="qe-phase15-") as directory:
        for name in replay.SCENARIOS:
            path=Path(directory)/(name+".db")
            pin=replay.specification(name)["sha256"]
            replay.create(path,name,pin)
            partial=replay.drain(path,pin,8)
            require(partial==replay.snapshot(path,pin),"partial reopen mismatch")
            final=replay.drain(path,pin)
            require(final==replay.snapshot(path,pin),"terminal reopen mismatch")
            results[name]=final
    return results

def link_notices(features,replays):
    require(set(replays)==set(replay.SCENARIOS),"replay inventory mismatch")
    feature_by_key={(r["decision_hour"],r["series"],r["window"]):r for r in features["features"]}
    require(len(feature_by_key)==52,"feature identity mismatch")
    links=[]
    for name in replay.SCENARIOS:
        report=replays[name]
        authority(report);prospective.checked(report)
        spec=report["contract"];replay.check_spec(spec,spec["sha256"])
        require(spec["scenario"]==name and spec["fixture_manifest_sha256"]==features["manifest"]["sha256"]
                and spec["feature_policy_sha256"]==features["policy"]["sha256"]
                and spec["reference_candidate_sha256"]==candidate()["sha256"]
                and spec["reference_execution_contract_sha256"]==execution_contract()["sha256"],
                "replay contract linkage mismatch")
        # Reconstruct every stored receipt from the fixed agenda. Comparing the
        # complete summary also checks counters, terminal state and head.
        rows=[(r["sequence"],canonical(r)) for r in report["receipts"]]
        require(canonical(report)==canonical(replay.summary(*replay.replay(spec,spec["sha256"],rows))),
                "replay summary mismatch")
        expected=("COMPLETE",4,4) if name=="nominal" else ("HALTED",1,1)
        require((report["status"],report["notices_scheduled"],report["notices_delivered"])==expected,
                "terminal replay coverage mismatch")
        pending={}
        for row in report["receipts"]:
            event,result=row["event"],row["result"]
            status=result["status"]
            if event["kind"]=="DECISION":
                hour=event["hour"]
                evidence=[{"series":s,"status":feature_by_key[hour,s,spec["window"]]["status"],
                           "sha256":feature_by_key[hour,s,spec["window"]]["sha256"]} for s in pit.SERIES]
                if status=="INPUT_VETO":
                    require(result["features"]==evidence and any(e["status"]!="AVAILABLE" for e in evidence),
                            "veto evidence mismatch")
                    continue
                require(status=="NOTICE_SCHEDULED","decision receipt mismatch")
                notice=result["notice"]
                require(notice["features"]==evidence and all(e["status"]=="AVAILABLE" for e in evidence),
                        "decision feature linkage mismatch")
                pending[notice["sha256"]]=row
            if status=="NOTICE_DELIVERED":
                notice=result["notice"];scheduled=pending.pop(notice["sha256"])
                require(scheduled["result"]["notice"]==notice and event["hour"]==notice["due_hour"],
                        "notice linkage mismatch")
                # Fixed independent resource checks at this boundary; no
                # accumulating balance, position, economic return or trade.
                check=liquidity.review(side="BUY",cash=1000,held=0,requested=8,
                        levels=((100,4),(105,6)),participation_bps=10000,cost_bps=40,
                        decision_hour=notice["decision_hour"],due_hour=notice["due_hour"],
                        observed_hour=event["hour"],mode="ALL_OR_NONE")
                require(check["status"]=="ACCEPTED" and check["fill_created"] is False,
                        "abstract boundary accounting mismatch")
                links.append(sealed({"scenario":name,"schedule_receipt_sha256":scheduled["sha256"],
                    "delivery_receipt_sha256":row["sha256"],"notice_sha256":notice["sha256"],
                    "feature_sha256":[e["sha256"] for e in notice["features"]],
                    "accounting":check,"independent_abstract_case":True,"execution_authorized":False}))
        require(not pending,"unresolved linked notice")
    require(len(links)==5,"linked notice coverage mismatch")
    return links

def qualification():
    features=pit.report();replays=build_replays()
    costs=liquidity.qualification();splits=temporal.qualification()
    for report in (features,costs,splits):
        authority(report);prospective.checked(report)
    require(features["feature_count"]==52 and features["prefix_checks"]==13
            and len(features["observations"])==26,"feature coverage mismatch")
    require(len(costs["cases"])==11 and splits["fold_count"]==5 and splits["test_decisions"]==30,
            "accounting or partition coverage mismatch")
    require(costs["returns_computed"] is False and splits["training_performed"] is False
            and splits["statistical_inference_performed"] is False,"economic boundary mismatch")
    links=link_notices(features,replays)
    draft=load(prospective.PROTOCOL);review=inspect(draft)
    previous=prospective.qualification()
    require(len(review["missing_references"])==12 and review["references_authenticated"] is False
            and review["missing_references"]==previous["missing_protocol_references"]
            and review["historical_completeness"]=="INCOMPLETE"
            and review["effective_independent_trials"] is None,"protocol evidence boundary mismatch")
    require(previous["admission_guard_denied"] is True and previous["reserved_period_denied"] is True,
            "prior admission boundary mismatch")
    require(draft["candidate"]["identity"] is None and draft["data"]["development"] is None
            and draft["data"]["evaluation"] is None,"unapproved research scope changed")
    guards={"research_denied":prospective.denied(require_open),
            "reserved_period_denied":prospective.denied(
                lambda:protect_dates(date(2025,2,1),date(2025,12,31)))}
    return sealed({"schema":1,"classification":CLASS,"status":"PASS_OFFLINE_ENGINEERING_PACKET_ONLY",
                   "components":{"point_in_time":features,"event_replays":replays,
                                 "liquidity":costs,"temporal":splits,"prospective":previous},
                   "linked_notice_checks":links,"protocol_review":review,"guards":guards,
                   "scope_conflict":{"draft_unit":draft["analysis_plan"]["unit"],
                       "execution_scope":execution_contract()["scope"],
                       "disposition":"UNRESOLVED_REQUIRES_INDEPENDENT_PROTOCOL_REVIEW"},
                   "outstanding":["independent historical completeness and custody",
                       "actual unseen data windows and observed receipt evidence",
                       "candidate and estimand approval","actual venue precision and cost calibration",
                       "statistical design and multiplicity review","independent budget and security disposition",
                       "explicit admission and release"],
                   "training_performed":False,"returns_computed":False,"confirmatory_inference":False,
                   "holdout_release_authorized":False,"reference_candidate_executed":False,
                   **pit.AUTHORITY})

def read(path):
    path=Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=LIMIT,"bounded packet required")
    with path.open("rb") as stream:raw=stream.read(LIMIT+1)
    require(0<len(raw)<=LIMIT,"packet size exceeded")
    row=json.loads(raw)
    require(raw==(canonical(row)+"\n").encode(),"noncanonical packet")
    return raw,row

def verify(path,expected_sha256):
    raw,row=read(path)
    require(type(expected_sha256) is str and hashlib.sha256(raw).hexdigest()==expected_sha256,
            "independent packet file pin mismatch")
    prospective.checked(row)
    require(canonical(row)==canonical(qualification()),"packet differs from fixed engineering reconstruction")
    return {"classification":CLASS,"status":"VERIFIED_FIXED_ENGINEERING_PACKET_ONLY",
            "file_sha256":expected_sha256,"packet_sha256":row["sha256"],
            "linked_notice_checks":len(row["linked_notice_checks"]),
            "missing_protocol_references":len(row["protocol_review"]["missing_references"]),
            **pit.AUTHORITY}

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("create");a.add_argument("output",type=Path)
    a=sub.add_parser("verify");a.add_argument("packet",type=Path);a.add_argument("--sha256",required=True)
    a=p.parse_args()
    if a.action=="create":
        raw=(canonical(qualification())+"\n").encode()
        require(len(raw)<=LIMIT,"packet size exceeded")
        with a.output.open("xb") as f:f.write(raw)
    else:print(canonical(verify(a.packet,a.sha256)))

if __name__=="__main__":main()
