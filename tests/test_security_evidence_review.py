from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from deployment.security_evidence_review import review
from deployment.vulnerability_gate import assess,triage
from deployment.debian_review import compare,source_map

class SecurityEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.r=Path(tmp.name)/"runtime";self.r.mkdir()
        self.t=Path(tmp.name)/"tracker";self.t.mkdir()
        self.commit="a"*40
        scan={"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Target":"fixture","Vulnerabilities":[
            {"VulnerabilityID":"FIXTURE-1","PkgName":"fixture","InstalledVersion":"1","Severity":"HIGH"}]}]}
        raw=json.dumps(scan).encode();(self.r/"vulnerabilities.json").write_bytes(raw)
        binding={"source_commit":self.commit,"image_id":"sha256:"+"b"*64,"scan_sha256":sha256(raw).hexdigest()}
        self.put(self.r,"build-evidence.json",binding)
        self.put(self.r,"security-decision.json",dict(assess(scan),**binding))
        details=dict(triage(scan),**binding)
        self.put(self.r,"vulnerability-triage.json",details)
        tr=(self.r/"vulnerability-triage.json").read_bytes()
        (self.t/"vulnerability-triage.json").write_bytes(tr)
        src=b"fixture\t1\tfixture\t1\n"
        for root in (self.r,self.t):(root/"source-packages.tsv").write_bytes(src)
        self.cross=compare(details,source_map(src.decode()),{"fixture":{"FIXTURE-1":{"releases":{"trixie":{"status":"open"}}}}})
        self.cross.update(tracker_sha256="c"*64,triage_sha256=sha256(tr).hexdigest(),source_packages_sha256=sha256(src).hexdigest())
        self.put(self.t,"debian-review.json",self.cross)

    def put(self,root,name,value):
        (root/name).write_text(json.dumps(value,sort_keys=True))

    def test_bound_blocked_evidence(self):
        r=review(self.r,self.t,self.commit)
        self.assertEqual(r["blocking_occurrences"],1)
        self.assertEqual(r["security_gate"],"BLOCKED")
        self.assertFalse(r["release_authorized"])
        self.assertFalse(r["tracker_assessment_recomputed"])

    def test_wrong_commit_and_mixed_image(self):
        with self.assertRaises(ValueError):review(self.r,self.t,"d"*40)
        self.cross["image_id"]="sha256:"+"d"*64
        self.put(self.t,"debian-review.json",self.cross)
        with self.assertRaises(ValueError):review(self.r,self.t,self.commit)

    def test_missing_occurrence_and_waiver(self):
        self.cross["rows"]=[]
        self.put(self.t,"debian-review.json",self.cross)
        with self.assertRaises(ValueError):review(self.r,self.t,self.commit)
        self.cross["waivers"]=1
        self.put(self.t,"debian-review.json",self.cross)
        with self.assertRaises(ValueError):review(self.r,self.t,self.commit)

    def test_changed_scan(self):
        (self.r/"vulnerabilities.json").write_text("{}")
        with self.assertRaises(ValueError):review(self.r,self.t,self.commit)
