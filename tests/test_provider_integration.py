import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from quantedge.provider_integration import create,invoke,reserve,recover,snapshot,qualification
from quantedge.provider_adapter import configuration
from quantedge.intelligence_providers import encode
from quantedge.intelligence_checkpoint import connect

class ProviderIntegrationTests(unittest.TestCase):
    def test_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual(len(r["cases"]),10)
        self.assertEqual((r["serial_successes"],r["serial_denials"],r["serial_uncertain"]),(2,3,5))
        self.assertEqual(r["race"],dict(contenders=4,winners=2,denied=2))
        self.assertEqual(r["model_calls"],0)

    def test_reserve_before_worker_and_no_retry(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"db"
            sha=create(p)["sha256"]
            c=configuration()
            def failure(config):
                self.assertEqual(snapshot(p,sha)["ledger"]["active"][0]["status"],"STARTED")
                return "PROCESS_FAILED",None
            with patch("quantedge.provider_integration.execute",side_effect=failure) as worker:
                result=invoke(p,sha,encode(c),c["sha256"],0)
                self.assertEqual(result["status"],"UNCERTAIN_CHARGE")
                with self.assertRaises(PermissionError):
                    invoke(p,sha,encode(c),c["sha256"],0)
                worker.assert_called_once()

    def test_configuration_denial_before_worker_and_reservation(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"db"
            sha=create(p)["sha256"]
            c=configuration()
            before=snapshot(p,sha)
            with patch("quantedge.provider_integration.execute") as worker:
                with self.assertRaises(PermissionError):
                    invoke(p,sha,encode(c),"0"*64,0)
                worker.assert_not_called()
            self.assertEqual(snapshot(p,sha),before)

    def test_interruption_and_missing_evidence(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"db"
            sha=create(p)["sha256"]
            c=configuration()
            _,row=reserve(p,sha,encode(c),c["sha256"],0)
            recover(p,sha,0,row["sha256"])
            self.assertEqual(snapshot(p,sha)["ledger"]["uncertain_count"],1)
            with closing(connect(p)) as db,db:
                db.execute("DELETE FROM integration_evidence")
            with self.assertRaises(ValueError):
                snapshot(p,sha)

    def test_wrong_policy_and_duplicate_creation(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"db"
            sha=create(p)["sha256"]
            before=snapshot(p,sha)
            with self.assertRaises(ValueError):
                snapshot(p,"0"*64)
            with self.assertRaises(FileExistsError):
                create(p)
            self.assertEqual(snapshot(p,sha),before)
