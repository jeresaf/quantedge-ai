import unittest
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from deployment.migration_fixture_review import pending, review_pending
from deployment.signed_smoke import prepare
from deployment.runtime_migration_review import assess

def fixture():
    data={}
    for d in ("forward","reverse"):
        pending={"job_id":d,"reserved":0,"started":0,"unallocated":7,"status":"QUEUED",
                 "state_sha256":"b"*64,"production_admission":False,"real_orders":0}
        terminal={"job_id":d,"reserved":7,"started":7,"evidence_sha256":"a"*64,
                  "production_admission":False,"real_orders":0}
        for n in ("pending-source","pending-target"):
            data[d+"-"+n]=dict(pending)
        for n in ("verified-target","verified-source","verified-rollback","verified-return"):
            data[d+"-"+n]=dict(terminal)
        for n,status in (("complete","COMPLETE"),("rollback","IDLE"),("return","IDLE")):
            data[d+"-"+n]={"outcomes":{status:1},"production_admission":False,"real_orders":0}
    return data

class RuntimeMigrationTests(unittest.TestCase):
    def test_both_directions(self):
        self.assertEqual(assess(fixture())["started_operations"],14)
    def test_evidence_change_rejected(self):
        d=fixture()
        d["reverse-verified-rollback"]["evidence_sha256"]="b"*64
        with self.assertRaises(ValueError):
            assess(d)
    def test_duplicate_completion_rejected(self):
        d=fixture()
        d["forward-rollback"]["outcomes"]={"COMPLETE":1}
        with self.assertRaises(ValueError):
            assess(d)

    def test_premature_reservation_rejected(self):
        d=fixture()
        for n in ("pending-source","pending-target"):
            d["forward-"+n]["reserved"]=7
        with self.assertRaises(ValueError):
            assess(d)

    @unittest.skipUnless(shutil.which("openssl"),"OpenSSL required")
    def test_actual_signed_pending_fixture(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"state"
            root.mkdir(mode=0o700)
            policy=Path(tmp)/"policy.json"
            prepare(root,policy)
            a=pending(root,policy)
            self.assertEqual(a["status"],"QUEUED")
            self.assertEqual((a["reserved"],a["started"],a["unallocated"]),(0,0,7))
            self.assertEqual(a,pending(root,policy))

    def test_claimed_state_rejected(self):
        state={"jobs":[{"status":"CLAIMED","reserved":0,"claimed_at":"x",
                        "worker_started":None,"needs_recovery":False,"trials":[]}],
               "reserved":0,"started":0,"unallocated":7,"production_admission":False}
        with self.assertRaises(ValueError):
            review_pending(state)
