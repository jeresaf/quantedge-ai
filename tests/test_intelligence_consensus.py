from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import unittest

from quantedge.experiment_registry import canonical
from quantedge.intelligence_architecture import rehearse,SCENARIOS
from quantedge.intelligence_checkpoint import view,validate,cancel_receipt
from quantedge.intelligence_portability import FORMAT
from quantedge.intelligence_specialists import run
from quantedge.intelligence_critics import review
from quantedge.intelligence_consensus import create,snapshot,record_notice,decision

def evidence(scenario,cursor=10,cancel=False,tamper=False):
    plan=rehearse(scenario)
    events=plan["events"][:cursor]
    if cancel:
        events=events+[cancel_receipt(plan,events)]
    state=view(plan,events,validate(plan,events))
    report=run(state)
    if tamper:
        report["production_admission"]=True
    assessment=review(state,report)
    return tuple((canonical(obj)+"\n").encode() for obj in
                 ({"format":FORMAT,"state":state},report,assessment))

def setup(root,scenario,**kwargs):
    blobs=evidence(scenario,**kwargs)
    paths=[root/n for n in ("checkpoint.json","report.json","assessment.json")]
    for p,raw in zip(paths,blobs):
        p.write_bytes(raw)
    sha=hashlib.sha256(blobs[0]).hexdigest()
    path=root/"docket.db"
    state=create(*paths,path,sha)
    return path,state,paths,sha

def ack(path,state):
    return record_notice(path,state["decision"]["evidence_sha256"],state["cursor"],
                         state["head"],state["next_requirement"]["sha256"])

class ConsensusDocketTests(unittest.TestCase):
    def test_all_routes_and_notice_recording_never_closes_review(self):
        expected={"nominal":[],"data_gap":["DATA_QUALITY_REVIEWER"],
                  "validation_veto":["VALIDATION_REVIEWER","SPECIALIST_REVIEWER","INDEPENDENT_CRITIC_REVIEWER"],
                  "risk_veto":["RISK_REVIEWER"]}
        with TemporaryDirectory() as tmp:
            for scenario in SCENARIOS:
                root=Path(tmp)/scenario
                root.mkdir()
                path,state,_,_=setup(root,scenario)
                d=state["decision"]
                roles=[r["reviewer_role"] for r in d["requirements"]]
                self.assertEqual(roles,expected[scenario])
                while state["next_requirement"] is not None:
                    state=ack(path,state)
                    self.assertEqual(snapshot(path,d["evidence_sha256"]),state)
                self.assertEqual(state["outstanding_reviews"],len(roles))
                self.assertFalse(state["independent_review_verified"])
                self.assertEqual(state["decision"],d)
                self.assertEqual(state["notice_status"],"RECORDED" if roles else "NOT_REQUIRED")
                self.assertFalse(state["research_admission"])
                with self.assertRaises(PermissionError):
                    record_notice(path,d["evidence_sha256"],state["cursor"],state["head"],"0"*64)

    def test_integrity_precedence_and_veto_preserved(self):
        with TemporaryDirectory() as tmp:
            path,state,_,_=setup(Path(tmp),"risk_veto",tamper=True)
            self.assertEqual(state["disposition"],"BLOCKED_EVIDENCE_INTEGRITY")
            self.assertEqual([r["reviewer_role"] for r in state["decision"]["requirements"]],
                             ["INDEPENDENT_INTEGRITY_REVIEWER","RISK_REVIEWER"])
            state=ack(path,ack(path,state))
            self.assertEqual(state["outstanding_reviews"],2)
            self.assertEqual(state["disposition"],"BLOCKED_EVIDENCE_INTEGRITY")

    def test_early_objection_and_cancellation(self):
        for scenario,cursor,cancel,count,status in (
            ("nominal",2,False,0,"INCOMPLETE"),("nominal",2,True,0,"CANCELLED"),
            ("validation_veto",4,False,2,"BLOCKED_CRITIC_CHALLENGE"),
            ("risk_veto",6,True,1,"BLOCKED_SPECIALIST_VETO")):
            blobs=evidence(scenario,cursor,cancel)
            d=decision(*blobs,hashlib.sha256(blobs[0]).hexdigest())
            self.assertEqual(len(d["requirements"]),count)
            self.assertEqual(d["resolution"]["disposition"],status)
            self.assertEqual(d["resolution"]["cancellation_preserved"],cancel)

    def test_concurrent_notice_and_stale_rejection(self):
        with TemporaryDirectory() as tmp:
            path,state,_,_=setup(Path(tmp),"validation_veto")
            def attempt(_):
                try:
                    ack(path,state)
                    return "COMMITTED"
                except PermissionError:
                    return "STALE"
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(attempt,range(2))),["COMMITTED","STALE"])
            after=snapshot(path,state["decision"]["evidence_sha256"])
            self.assertEqual(after["cursor"],1)
            self.assertEqual(after["outstanding_reviews"],3)

    def test_rollback_and_wrong_evidence_or_requirement(self):
        with TemporaryDirectory() as tmp:
            path,state,_,_=setup(Path(tmp),"risk_veto")
            sha=state["decision"]["evidence_sha256"]
            db=sqlite3.connect(path)
            db.execute("INSERT INTO escalation_notice VALUES(1,'invalid')")
            db.close()
            self.assertEqual(snapshot(path,sha),state)
            with self.assertRaises(ValueError):
                snapshot(path,"0"*64)
            with self.assertRaises(PermissionError):
                record_notice(path,sha,state["cursor"],state["head"],"0"*64)
            self.assertEqual(snapshot(path,sha),state)
            self.assertEqual(ack(path,state)["cursor"],1)

    def test_tamper_and_no_overwrite(self):
        with TemporaryDirectory() as tmp:
            path,state,paths,sha=setup(Path(tmp),"data_gap")
            after=ack(path,state)
            evidence_sha=state["decision"]["evidence_sha256"]
            with self.assertRaises(FileExistsError):
                create(*paths,path,sha)
            self.assertEqual(snapshot(path,evidence_sha),after)
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("UPDATE escalation_notice SET receipt='{}'")
            with self.assertRaises(ValueError):
                snapshot(path,evidence_sha)
        with TemporaryDirectory() as tmp:
            path,state,_,_=setup(Path(tmp),"nominal")
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("UPDATE docket SET decision='{}'")
            with self.assertRaises(ValueError):
                snapshot(path,state["decision"]["evidence_sha256"])
