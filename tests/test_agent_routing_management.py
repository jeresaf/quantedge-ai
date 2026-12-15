from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import sqlite3
import unittest
from quantedge import agent_queue as q,agent_profiles as p,agent_management as api
from quantedge.intelligence_providers import encode,validate_response
from quantedge.intelligence_invocations import execute,worker_command
from quantedge.experiment_registry import canonical

class RoutingManagementTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"queue.db";q.create(self.path)

    def call(self,op,**args):
        return api.dispatch(self.path,encode({"schema":1,"operation":op,"arguments":args}))

    def test_two_actual_worker_profiles_agree(self):
        spec=q.task_spec("a","nominal",routing_policy="split-v1")
        for cursor in (2,4,5):
            cfg=q.configuration(spec,cursor)
            self.assertEqual(cfg["profile"],p.SPECIALIST)
            status,a=execute(cfg)
            status_b,b=execute(dict(cfg,profile=p.MOCK))
            self.assertEqual((status,status_b),("SUCCEEDED","SUCCEEDED"))
            self.assertEqual(a,b)
            _,event,state=q.context(spec,cursor)
            validate_response(state,event["role"],cfg["request"],a)

    def test_split_claims_persist_and_legacy_compatible(self):
        q.submit(self.path,"legacy","data_gap")
        self.call("submit",task="split",scenario="nominal",routing_policy="split-v1")
        self.call("advance",limit=20,workers=2)
        states=q.snapshot(self.path)["tasks"]
        self.assertEqual([s["status"] for s in states],["VETOED","COMPLETE"])
        self.assertNotIn("routing_policy",states[0])
        self.assertEqual(states[1]["routing_sha256"],p.routing("split-v1")["sha256"])
        self.assertEqual([r["role"] for r in states[1]["completed"] if r["profile"]==p.SPECIALIST],
                         list(p.SPLIT_ROLES))
        self.assertEqual(q.snapshot(self.path)["tasks"],states)
        self.call("refresh")
        status=self.call("status")
        self.assertEqual(status["result"]["projections"]["memory_records"],13)
        self.assertFalse(status["research_admission"])
        self.assertEqual(status["actual_api_spend"],0)

    def test_forged_dispatch_profile_denied_before_worker(self):
        s=q.submit(self.path,"a","nominal",routing_policy="split-v1")
        c=q.claim(self.path,"a",s["head"])
        c["configuration"]["profile"]=p.SPECIALIST
        with patch("quantedge.agent_queue.execute") as worker:
            with self.assertRaises(PermissionError):q.execute_claim(self.path,c)
            worker.assert_not_called()
        self.assertEqual(q.snapshot(self.path)["tasks"][0]["status"],"RUNNING")

    def test_failed_selected_profile_no_fallback(self):
        q.submit(self.path,"a","nominal","RESEARCH","failure",routing_policy="split-v1")
        s=q.run_parallel(self.path,10,1)["queue"]["tasks"][0]
        self.assertEqual((s["status"],s["cursor"],s["claims"]),("FAILED",2,3))
        self.assertEqual(q.run_parallel(self.path,10,1)["steps_dispatched"],0)

    def test_policy_tamper_fails_replay(self):
        q.submit(self.path,"a","nominal",routing_policy="split-v1")
        with closing(sqlite3.connect(self.path)) as db,db:
            row=json.loads(db.execute("SELECT spec FROM queue_task").fetchone()[0])
            row["routing_policy"]="baseline-v1"
            db.execute("UPDATE queue_task SET spec=?",(canonical(row),))
        with self.assertRaisesRegex(ValueError,"specification mismatch"):q.snapshot(self.path)

    def test_unknown_provider_and_management_operation_denied(self):
        with self.assertRaises(PermissionError):p.adapter("external-model")
        with self.assertRaises(PermissionError):self.call("activate")
        with self.assertRaises(ValueError):self.call("submit",task="a",scenario="nominal",routing_policy="external")
        with self.assertRaises(ValueError):self.call("status",extra=True)
        self.assertEqual(q.snapshot(self.path)["tasks"],[])

    def test_management_veto_review_and_status(self):
        self.call("submit",task="veto",scenario="risk_veto",routing_policy="split-v1")
        self.call("advance",limit=10,workers=2)
        self.call("refresh")
        s=self.call("status")["result"]["tasks"][0]
        r=self.call("review",task="veto",head=s["head"],recommendation="DESIGN_COMPLETE_ONLY")
        self.assertEqual(r["result"]["decision"],"STOP_DESIGN")
        self.assertFalse(r["strategy_modified"])
        self.assertEqual(self.call("status")["result"]["projections"]["reviews"],[r["result"]])

    def test_status_is_read_only_and_explicitly_stale(self):
        self.assertEqual(self.call("status")["result"]["projections"]["status"],"NOT_INITIALIZED")
        self.call("refresh")
        self.call("submit",task="a",scenario="nominal",routing_policy="baseline-v1")
        self.call("advance",limit=1,workers=1)
        with self.assertRaises(PermissionError):self.call("status")
        self.call("refresh")
        self.assertEqual(self.call("status")["result"]["projections"]["memory_records"],1)

    def test_worker_command_preserves_isolation_and_program_switch(self):
        import sys
        base={"fault_mode":"normal"}
        legacy=worker_command(base)
        self.assertEqual(legacy[:4],[sys.executable,"-I","-B","-c"])
        self.assertEqual(len(legacy),7)
        self.assertTrue(legacy[4].endswith("worker(sys.argv[2])"))
        for profile in p.PROFILES:
            command=worker_command(dict(base,profile=profile))
            self.assertEqual(command[:4],legacy[:4])
            self.assertEqual(command[5:7],legacy[5:7])
            self.assertEqual(len(command),8)
            self.assertEqual(command[7],profile)
            self.assertTrue(command[4].endswith("worker(sys.argv[2],sys.argv[3])"))
        with self.assertRaises(PermissionError):
            worker_command(dict(base,profile="external-model"))

    def test_routed_supervisor_runs_before_selected_failure(self):
        spec=q.task_spec("a","nominal","RESEARCH","failure",routing_policy="split-v1")
        for cursor in (0,1):
            cfg=q.configuration(spec,cursor)
            self.assertEqual(cfg["profile"],p.MOCK)
            status,raw=execute(cfg)
            self.assertEqual(status,"SUCCEEDED")
            _,event,state=q.context(spec,cursor)
            validate_response(state,event["role"],cfg["request"],raw)
        cfg=q.configuration(spec,2)
        self.assertEqual(cfg["profile"],p.SPECIALIST)
        self.assertEqual(execute(cfg),("PROCESS_FAILED",None))
