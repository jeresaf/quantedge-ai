from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
import json
import unittest
from fixture_registry import Registry
from quantedge.experiment_registry import digest
from quantedge.ledger_review import review
from quantedge.research_program import catalog,assess

class ReviewTests(unittest.TestCase):
    def test_complete_failed_unresolved_and_no_writes(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"registry.sqlite3";r=Registry(p)
            a=r.register({"a":1},2);r.claim(a)
            seq=r.begin(a,"a",{});r.finish(a,seq,"OK",{"x":1})
            r.close(a,"COMPLETE",{"campaign_id":a,"attempts":1})
            b=r.register({"b":1},2);r.claim(b)
            seq=r.begin(b,"b",{});r.finish(b,seq,"FAILED",{"reason":"fixture"})
            r.begin(b,"unfinished",{});r.close(b,"FAILED",{})
            before=p.read_bytes();out=review(p)
            self.assertEqual((out["attempts"],out["ok"],out["failed"],out["unresolved"]),(3,1,1,1))
            self.assertEqual(p.read_bytes(),before)
            self.assertEqual(review(p),out)
            self.assertEqual(out["promotion"],"BLOCKED")
    def test_detect_vector_tamper_and_missing(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"r.sqlite3";r=Registry(p);cid=r.register({},1);r.claim(cid)
            seq=r.begin(cid,"x",{});xs=["0.01","0.02"]
            r.finish(cid,seq,"OK",{"bar_returns":xs,"bar_return_count":2,"bar_returns_sha256":digest(xs)})
            r.close(cid,"COMPLETE",{"attempts":1})
            self.assertEqual(review(p)["ok"],1)
            with closing(r.connect()) as db,db:
                bad={"bar_returns":["0.03"],"bar_return_count":2,"bar_returns_sha256":digest(xs)}
                db.execute("UPDATE outcome SET payload=?,digest=?",(json.dumps(bad),digest(bad)))
            with self.assertRaisesRegex(ValueError,"return vector"): review(p)
            with self.assertRaises(ValueError): review(Path(t)/"missing")
    def test_legacy_and_joint(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"r.sqlite3";r=Registry(p)
            scope=(date(2024,1,1),date(2024,12,31),date(2025,2,1),date(2025,12,31))
            a=r.register({},1,scopes=(("BTCUSDT",*scope),("ETHUSDT",*scope)))
            self.assertEqual(len(review(p)["campaigns"][0]["scopes"]),2)
            # A separate pre-joint database must still be readable.
            q=Path(t)/"old.sqlite3";old=Registry(q);old.register({},1,scope=("BTCUSDT",*scope))
            with closing(old.connect()) as db,db: db.execute("DROP TABLE joint_reservation")
            self.assertEqual(len(review(q)["campaigns"][0]["scopes"]),1)
    def test_attempt_gap_and_sidecar(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"r.sqlite3";r=Registry(p);a=r.register({},2);r.claim(a);r.begin(a,"a",{})
            side=Path(str(p)+"-wal");side.touch()
            with self.assertRaisesRegex(ValueError,"standalone"): review(p)
            side.unlink()
            with closing(r.connect()) as db,db: db.execute("UPDATE attempt SET seq=2")
            with self.assertRaisesRegex(ValueError,"sequence"): review(p)

class ProgrammeTests(unittest.TestCase):
    def test_known_lower_bound_and_reserved_dates(self):
        p=Path(__file__).resolve().parents[1]/"evidence"/"research-program-v1.json"
        data=catalog(p)
        r=assess(data,10,start=date(2024,1,1),end=date(2025,2,1))
        self.assertEqual(r["known_distinct_evaluations_lower_bound"],118)
        self.assertEqual(r["known_candidates"],30)
        self.assertEqual(r["known_descriptive_screens_passed"],0)
        self.assertIn("RESERVED_PERIOD",r["reasons"])
        self.assertEqual(r["new_attempts_authorized"],0)
        self.assertFalse(r["holdout_release_authorized"])
        a=assess(data,1,start=date(2021,1,1),end=date(2024,12,31))
        self.assertEqual(a["status"],"BLOCKED")
        self.assertNotIn("RESERVED_PERIOD",a["reasons"])
