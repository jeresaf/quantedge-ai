import unittest
from deployment.runtime_remediation_review import assess

class RuntimeRemediationTests(unittest.TestCase):
    def fixture(self,fixes):
        obs={"source":"grype","severity":"HIGH","reported_fixes":fixes}
        combined={"blocking_occurrences":2,"findings":[
            {"id":"CVE-fixture","package":p,"version":"1-r0","observations":[obs]}
            for p in ("busybox","ssl_client")]}
        secdb={"installed_packages":{p:{"version":"1-r0","origin":"busybox"}
                                    for p in ("busybox","ssl_client")}}
        return combined,secdb
    def test_source_grouping_and_no_fix(self):
        r=assess(*self.fixture([]),"AVAILABLE")
        self.assertEqual(r["distinct_origin_blockers"],1)
        self.assertEqual(r["blockers"][0]["remediation_status"],"NO_SCANNER_REPORTED_FIX")
        self.assertFalse(r["package_availability_is_fix_evidence"])
    def test_reported_fix_not_verified(self):
        r=assess(*self.fixture(["2-r0"]),"UNAVAILABLE")
        self.assertEqual(r["blockers"][0]["remediation_status"],"REPORTED_FIX_REQUIRES_VALIDATION")
        self.assertEqual(r["verified_fixes"],0)
        self.assertFalse(r["release_authorized"])
    def test_count_mismatch_rejected(self):
        combined,secdb=self.fixture([])
        combined["blocking_occurrences"]=1
        with self.assertRaises(ValueError):
            assess(combined,secdb,"AVAILABLE")
