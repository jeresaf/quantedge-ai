from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import unittest

from quantedge.experiment_registry import canonical
from quantedge.intelligence_architecture import rehearse
from quantedge.intelligence_checkpoint import view,validate
from quantedge.intelligence_portability import FORMAT
from quantedge.intelligence_providers import prepare,encode,MAX_BYTES
from quantedge.intelligence_budget import (create,snapshot,reserve,invoke,recover,finish,
    usage,DEFAULT_LIMITS)

def fixture(root,limits=None,mode="normal",scenario="nominal"):
    plan=rehearse(scenario)
    state=view(plan,plan["events"],validate(plan,plan["events"]))
    raw=(canonical({"format":FORMAT,"state":state})+"\n").encode()
    source=root/"checkpoint.json"
    source.write_bytes(raw)
    db=root/"budget.db"
    initial=create(source,db,hashlib.sha256(raw).hexdigest(),limits,3000,mode)
    return db,initial["policy"]["sha256"],state,initial

class SharedBudgetTests(unittest.TestCase):
    def test_multiple_successes_and_exact_accounting(self):
        with TemporaryDirectory() as tmp:
            db,sha,state,_=fixture(Path(tmp))
            for role in ("SUPERVISOR","MARKET_INTELLIGENCE"):
                result=invoke(db,sha,role)
                self.assertEqual(result["invocations"][role]["status"],"SUCCEEDED")
                self.assertEqual(snapshot(db,sha),result)
            self.assertEqual(result["attempts_reserved"],2)
            self.assertEqual(result["attempts_succeeded"],2)
            expected={k:0 for k in DEFAULT_LIMITS}
            accepted=dict(expected)
            for role,item in result["invocations"].items():
                request,_,_=prepare(state,role)
                for key,value in usage(len(encode(request)),MAX_BYTES).items():
                    expected[key]+=value
                for key,value in usage(len(encode(request)),len(encode(item["response"]))).items():
                    accepted[key]+=value
            self.assertEqual(result["charged"],expected)
            self.assertEqual(result["successful_fixture_usage"],accepted)
            self.assertFalse(result["actual_token_usage_measured"])
            self.assertEqual(result["actual_api_spend"],0)
            self.assertEqual(result["model_calls"],0)
            self.assertFalse(result["production_admission"])
            with self.assertRaises(PermissionError):
                invoke(db,sha,"SUPERVISOR")

    def test_independent_ceiling_boundaries(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            _,_,state,_=fixture(root)
            request,_,_=prepare(state,"SUPERVISOR")
            charge=usage(len(encode(request)),MAX_BYTES)
            for key,value in charge.items():
                for offset in (-1,0):
                    directory=root/(key+str(offset))
                    directory.mkdir()
                    limits={**DEFAULT_LIMITS,key:value+offset}
                    db,sha,_,before=fixture(directory,limits)
                    if offset<0:
                        with self.assertRaisesRegex(PermissionError,key):
                            reserve(db,sha,"SUPERVISOR")
                        self.assertEqual(snapshot(db,sha),before)
                    else:
                        _,_,after=reserve(db,sha,"SUPERVISOR")
                        self.assertEqual(after["remaining"][key],0)
                        with self.assertRaises(PermissionError):
                            reserve(db,sha,"MARKET_INTELLIGENCE")

    def test_concurrent_last_slot(self):
        with TemporaryDirectory() as tmp:
            db,sha,_,_=fixture(Path(tmp),{**DEFAULT_LIMITS,"attempts":1})
            def attempt(role):
                try:
                    reserve(db,sha,role)
                    return "RESERVED"
                except PermissionError:
                    return "DENIED"
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(attempt,("SUPERVISOR","MARKET_INTELLIGENCE"))),
                                      ["RESERVED","DENIED"])
            self.assertEqual(snapshot(db,sha)["attempts_reserved"],1)

    def test_failure_retains_charge(self):
        with TemporaryDirectory() as tmp:
            db,sha,_,_=fixture(Path(tmp),{**DEFAULT_LIMITS,"attempts":1},"failure")
            result=invoke(db,sha,"SUPERVISOR")
            self.assertEqual(result["invocations"]["SUPERVISOR"]["status"],"PROCESS_FAILED")
            self.assertEqual(result["attempts_failed"],1)
            self.assertEqual(result["remaining"]["attempts"],0)
            self.assertEqual(result["successful_fixture_usage"]["mock_credits"],0)
            self.assertGreater(result["charged"]["mock_credits"],0)
            with self.assertRaises(PermissionError):
                invoke(db,sha,"MARKET_INTELLIGENCE")

    def test_recovery_fences_completion_and_other_attempts_survive(self):
        with TemporaryDirectory() as tmp:
            db,sha,_,_=fixture(Path(tmp))
            _,first,_=reserve(db,sha,"SUPERVISOR")
            _,second,before=reserve(db,sha,"MARKET_INTELLIGENCE")
            after=recover(db,sha,"SUPERVISOR",first["sha256"])
            self.assertEqual(after["charged"],before["charged"])
            self.assertEqual(after["attempts_pending"],1)
            with self.assertRaises(PermissionError):
                finish(db,sha,"SUPERVISOR",first["sha256"],"PROCESS_FAILED")
            final=recover(db,sha,"MARKET_INTELLIGENCE",second["sha256"])
            self.assertEqual(final["attempts_failed"],2)
            self.assertEqual(final["attempts_pending"],0)
            self.assertEqual(final["charged"],before["charged"])

    def test_policy_skipped_role_and_tamper_rejection(self):
        with TemporaryDirectory() as tmp:
            db,sha,_,before=fixture(Path(tmp),scenario="data_gap")
            with self.assertRaises(ValueError):
                reserve(db,"0"*64,"SUPERVISOR")
            with self.assertRaises(PermissionError):
                reserve(db,sha,"RESEARCH")
            self.assertEqual(snapshot(db,sha),before)
            _,_,after=reserve(db,sha,"SUPERVISOR")
            with closing(sqlite3.connect(db)) as conn,conn:
                conn.execute("UPDATE budget_event SET receipt=replace(receipt, '\"attempts\":1', '\"attempts\":0')")
            with self.assertRaises(ValueError):
                snapshot(db,sha)

    def test_uncommitted_reservation_rollback_and_no_overwrite(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            db,sha,_,before=fixture(root)
            raw=(root/"checkpoint.json").read_bytes()
            with self.assertRaises(FileExistsError):
                create(root/"checkpoint.json",db,hashlib.sha256(raw).hexdigest())
            conn=sqlite3.connect(db)
            conn.execute("INSERT INTO budget_event VALUES(1,'{}',NULL)")
            conn.close()
            self.assertEqual(snapshot(db,sha),before)
            self.assertEqual(reserve(db,sha,"SUPERVISOR")[2]["attempts_reserved"],1)
