import hashlib
import io
import unittest
from unittest.mock import patch
from zipfile import ZipFile
from deployment import phase20_ledger_fingerprints as f
from deployment import phase20_adjacent_history as h

class LedgerBoundsTests(unittest.TestCase):
    def archive(self,content):
        b=io.BytesIO()
        with ZipFile(b,"w",compression=8) as z:z.writestr("experiment.sqlite3",content)
        return b.getvalue()
    def test_exact_large_member(self):
        content=b"x"*3731456
        with patch.dict(f.LEDGERS,{1:(len(content),hashlib.sha256(content).hexdigest())}):
            self.assertEqual(f.ledger(self.archive(content),1),content)
            with self.assertRaises(ValueError):f.ledger(self.archive(content[:-1]),1)
            with self.assertRaises(ValueError):f.ledger(self.archive(b"y"+content[1:]),1)
    def test_unknown_artifact_denied(self):
        with self.assertRaises(ValueError):f.ledger(self.archive(b"x"),0)
    def test_adjacent_metadata_does_not_count_trials(self):
        def get(path):
            path=path.split("?")[0]
            if path=="workflows":
                return {"total_count":1,"workflows":[{"id":1,"path":".github/workflows/"+h.ADJACENT[0]}]}
            if path=="workflows/1/runs":
                return {"total_count":1,"workflow_runs":[{"id":2,"run_attempt":1,"head_sha":"1"*40,"event":"push","status":"completed","conclusion":"success"}]}
            if path=="runs/2/artifacts":return {"total_count":0,"artifacts":[]}
            raise AssertionError(path)
        r=h.collect(get)
        self.assertEqual(r["runs_observed"],1)
        self.assertEqual(r["adjacent_trials_added"],0)
        self.assertEqual(len(r["missing_workflows"]),4)
        self.assertIsNone(r["effective_independent_trials"])
        self.assertFalse(r["raw_logs_or_artifacts_read"])
