import unittest
from deployment.runtime_migration_review import assess

def fixture():
    data={}
    for d in ("forward","reverse"):
        pending={"job_id":d,"reserved":7,"started":0,"production_admission":False,"real_orders":0}
        terminal={**pending,"started":7,"evidence_sha256":"a"*64}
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
