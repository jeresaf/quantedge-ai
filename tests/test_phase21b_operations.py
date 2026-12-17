"""Foundation guards (no skips); full failure-injection fixture is explicit."""
import json
from pathlib import Path
import tempfile
import unittest
from deployment import phase21b_operations as o
from deployment import phase21b_boundary as b

class AuditOperationTests(unittest.TestCase):
    def test_event_schema_and_clock(self):
        e=o.event(1,"PREPARE",o.CONFIGS["candidate"],100)
        self.assertEqual(o.validate_event(e),e)
        for invalid in (dict(e,token="redacted"),dict(e,attempt=True),dict(e,event_id="0"*32),dict(e,phase="OTHER"),dict(e,clock=-1)):
            with self.assertRaises(ValueError):o.validate_event(invalid)
        with self.assertRaises(ValueError):o.event(1,"COMMIT","0"*64,100)

    def test_real_signed_audit_and_replay_guard(self):
        with tempfile.TemporaryDirectory() as td:
            c=o.Controller.create(Path(td)/"audit",100)
            self.assertEqual(len(set(c.audit.trust.values())),3)
            c.apply(o.CONFIGS["candidate"],101)
            self.assertTrue(c.monitor(101)["fixture_admission"])
            self.assertFalse(c.monitor(162)["fixture_admission"])
            self.assertFalse(c.monitor(100)["fixture_admission"])
            cp=c.read()["checkpoint"];dest=Path(td)/"public"
            self.assertEqual(c.audit.export(dest,cp),cp)
            trust=b.sha((dest/"trust.json").read_bytes())
            self.assertEqual(o.verify_export(dest,trust,cp)["signed_records"],4)
            with self.assertRaises(ValueError):o.verify_export(dest,trust,o.ZERO)
            self.assertFalse(any(p.name=="key.pem" for p in dest.rglob("*")))
            p=dest/"sink-b"/"events.jsonl";raw=p.read_bytes();p.write_bytes(raw[:-1])
            with self.assertRaises(ValueError):o.verify_export(dest,trust,cp)
            p.write_bytes(raw)
            self.assertEqual(o.verify_export(dest,trust,cp)["events"],2)
            self.assertEqual({k:c.monitor(101)[k] for k in b.AUTHORITY},b.AUTHORITY)

    def test_journal_and_unlogged_config_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            c=o.Controller.create(Path(td)/"audit",100)
            c.write_config(0,o.CONFIGS["candidate"])
            self.assertFalse(c.monitor(100)["fixture_admission"])
            c.path.write_bytes(b"[]\n")
            self.assertFalse(c.monitor(100)["fixture_admission"])

    def test_private_fixture_directory_rejects_public_under_any_umask(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"public";p.mkdir(mode=0o700);p.chmod(0o755)
            self.assertEqual(p.stat().st_mode&0o777,0o755)
            with self.assertRaises(ValueError):o.private(p)

if __name__=="__main__":unittest.main()
