from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import unittest
from fixture_registry import Registry
from deployment.ledger_reconciliation import reconcile

class LedgerReconciliationTests(unittest.TestCase):
    def make(self,path,value,*,unresolved=False):
        registry=Registry(path)
        cid=registry.register({"fixture":"same"},2)
        registry.claim(cid)
        seq=registry.begin(cid,"one",{})
        if not unresolved:
            registry.finish(cid,seq,"OK",{"value":value})
            registry.close(cid,"COMPLETE",{"campaign_id":cid,"attempts":1})
        return cid

    def test_exact_copy_not_counted_twice(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"first.sqlite3";q=Path(tmp)/"copy.sqlite3"
            self.make(p,1)
            shutil.copyfile(p,q)
            before=p.read_bytes()
            r=reconcile([p,q])
            self.assertEqual(r["submitted_copies"],2)
            self.assertEqual(r["unique_ledger_bytes"],1)
            self.assertEqual(r["ledger_attempt_occurrences"],1)
            self.assertEqual(p.read_bytes(),before)
            self.assertIsNone(r["effective_independent_trials"])
            self.assertEqual(r["new_attempts_authorized"],0)

    def test_divergence_preserves_both_observations(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"first.sqlite3";q=Path(tmp)/"second.sqlite3"
            self.make(p,1);self.make(q,2)
            r=reconcile([p,q])
            self.assertEqual(r["distinct_campaign_ids"],1)
            self.assertEqual(r["divergent_campaign_ids"],1)
            self.assertEqual(r["ledger_attempt_occurrences"],2)
            self.assertEqual(len(r["campaigns"][0]["observations"]),2)
            self.assertEqual(r["promotion"],"BLOCKED")

    def test_unresolved_and_completed_not_collapsed(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"first.sqlite3";q=Path(tmp)/"second.sqlite3"
            self.make(p,1);self.make(q,1,unresolved=True)
            r=reconcile([p,q])
            self.assertEqual(r["divergent_campaign_ids"],1)
            self.assertEqual(sum(x["unresolved"] for x in r["ledger_records"]),1)

    def test_sidecar_and_missing_rejected(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"first.sqlite3"
            self.make(p,1)
            Path(str(p)+"-wal").touch()
            with self.assertRaises(ValueError):reconcile([p])
            with self.assertRaises(ValueError):reconcile([Path(tmp)/"missing"])
