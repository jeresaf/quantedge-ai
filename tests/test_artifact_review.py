from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from hashlib import sha256
import unittest
from quantedge.artifact_review import verify_zip
from fixture_registry import Registry
from quantedge.experiment_registry import canonical,digest

class ArtifactTests(unittest.TestCase):
    def test_exact_report_and_ledger_binding(self):
        with TemporaryDirectory() as t:
            root=Path(t);r=Registry(root/"experiment.sqlite3");cid=r.register({},1);r.claim(cid)
            seq=r.begin(cid,"fixture",{});r.finish(cid,seq,"OK",{})
            report={"campaign_id":cid,"attempts":1,"status":"EXPLORATORY_ONLY","promotion":"BLOCKED","holdout_accessed":False,
                    "candidates":[{"descriptive_screen":False}]}
            r.close(cid,"COMPLETE",report);h=digest(report)
            study={"study":"fixture","report_sha256":[h],"attempts":1,"candidates":1,"screens_passed":0}
            path=root/"a.zip"
            with ZipFile(path,"w") as z:
                z.write(root/"experiment.sqlite3","experiment.sqlite3")
                z.writestr("report.json",canonical({"report":report,"sha256":h}))
            expected={"id":1,"sha256":sha256(path.read_bytes()).hexdigest(),"files":["experiment.sqlite3","report.json"]}
            self.assertEqual(verify_zip(path,expected,study)["attempts"],1)
            with self.assertRaisesRegex(ValueError,"catalogue count"): verify_zip(path,expected,dict(study,attempts=2))
            with self.assertRaisesRegex(ValueError,"archive digest"): verify_zip(path,dict(expected,sha256="0"*64),study)
            with ZipFile(path,"a") as z: z.writestr("../escape","x")
            expected["sha256"]=sha256(path.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError,"member inventory"): verify_zip(path,expected,study)
