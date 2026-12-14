import unittest
from deployment.alpine_version_review import assess

class AlpineVersionTests(unittest.TestCase):
    def test_thresholds_and_zero_marker(self):
        inventory={"installed_packages":{"lib":{"origin":"src","version":"1-r0"}},
            "advisories":[{"origin":"src","channel":"main","secfixes":{
                "0":["CVE-zero"],"1-r0":["CVE-equal"],"2-r0":["CVE-new"],"bad space":["CVE-invalid"]}}]}
        r=assess(inventory,lambda a,b:"=" if a==b else "<")
        self.assertEqual(r["counts"],{"ZERO_THRESHOLD_REQUIRES_REVIEW":1,
            "INSTALLED_AT_OR_ABOVE_FIX":1,"INSTALLED_BELOW_FIX":1,"VERSION_COMPARISON_FAILED":1})
        self.assertFalse(r["release_authorized"])
    def test_missing_comparator(self):
        r=assess({"installed_packages":{"p":{"origin":"p","version":"1"}},
            "advisories":[{"origin":"p","channel":"main","secfixes":{"2":["CVE-x"]}}]},lambda a,b:"?")
        self.assertEqual(r["counts"],{"VERSION_COMPARISON_FAILED":1})
        self.assertFalse(r["production_admission"])
