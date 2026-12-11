from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys
import unittest
from quantedge.research_service import load_policy

class ServiceTests(unittest.TestCase):
    def policy(self):
        return {"owner_key":"a"*64,"reviewer_key":"b"*64,
                "evidence_sha256":"c"*64,"ceiling":7}

    def test_policy_validation(self):
        with TemporaryDirectory() as root:
            path=Path(root)/"policy.json"
            path.write_text(json.dumps(self.policy()))
            self.assertEqual(load_policy(path).ceiling,7)
            link=Path(root)/"link"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                load_policy(link)
            for raw in (json.dumps(dict(self.policy(),private_key="secret")),
                        '{"ceiling":7,"ceiling":8}', " "*4097):
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    load_policy(path)

    def test_idle_service(self):
        with TemporaryDirectory() as root:
            path=Path(root)/"policy.json"
            path.write_text(json.dumps(self.policy()))
            result=subprocess.run([sys.executable,"-m","quantedge.research_service",
                "--root",str(Path(root)/"queue"),"--policy",str(path),"--cycles","1"],
                capture_output=True,text=True,timeout=30,check=True)
            report=json.loads(result.stdout)
            self.assertEqual(report["outcomes"],{"IDLE":1})
            self.assertEqual(report["real_orders"],0)
            self.assertFalse(report["production_admission"])
