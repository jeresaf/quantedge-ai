from copy import deepcopy
import unittest
from deployment.security_delta import compare

def fixture(ids,version="1"):
    return {"blocking_occurrences":len(ids),"with_reported_fix":0,
            "without_reported_fix":len(ids),"release_authorized":False,
            "source_commit":"a"*40,"image_id":"sha256:"+"b"*64,"scan_sha256":"c"*64,
            "affected_package_groups":([{"class":"os-pkgs","target":"debian","package":"fixture",
               "installed_version":version,"findings":[{"id":i,"severity":"UNKNOWN","fixed_version":None}
               for i in ids]}] if ids else [])}

class SecurityDeltaTests(unittest.TestCase):
    def test_multiset_and_no_waiver(self):
        r=compare(fixture(["A","A","B"]),fixture(["A","C"]))
        self.assertEqual((r["unchanged_occurrences"],r["removed_occurrences"],r["added_occurrences"]),(1,2,1))
        self.assertEqual(r["security_disposition"],"BLOCKED")
        self.assertFalse(r["remediation_verified"])
        self.assertFalse(r["release_authorized"])

    def test_version_change_is_not_remediation(self):
        r=compare(fixture(["A"]),fixture(["A"],"2"))
        self.assertEqual((r["removed_occurrences"],r["added_occurrences"]),(1,1))
        self.assertFalse(r["remediation_verified"])

    def test_empty_current_requires_review(self):
        r=compare(fixture(["A"]),fixture([]))
        self.assertEqual(r["security_disposition"],"INDEPENDENT_REVIEW_REQUIRED")
        self.assertFalse(r["production_admission"])

    def test_inconsistent_counts_or_authority_rejected(self):
        a=fixture(["A"]);b=deepcopy(a);b["blocking_occurrences"]=0
        with self.assertRaises(ValueError):compare(a,b)
        b=deepcopy(a);b["release_authorized"]=True
        with self.assertRaises(ValueError):compare(a,b)
