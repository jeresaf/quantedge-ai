import unittest
from deployment.debian_review import compare,source_map

class DebianReviewTests(unittest.TestCase):
    def setUp(self):
        self.triage={"source_commit":"a"*40,"image_id":"sha256:"+"b"*64,
                     "scan_sha256":"c"*64,"blocking_occurrences":1,
                     "affected_package_groups":[{"class":"os-pkgs","package":"libsample",
                       "installed_version":"1:2.0-1+b1","findings":[{"id":"CVE-fixture","severity":"HIGH","fixed_version":None}]}]}
        self.sources=source_map("libsample\t1:2.0-1+b1\tsample\t1:2.0-1\n")
    def check_status(self,release,expected):
        tracker={"sample":{"CVE-fixture":{"releases":{"trixie":release}}}}
        r=compare(self.triage,self.sources,tracker)
        self.assertEqual(r["assessment_counts"],{expected:1})
        self.assertFalse(r["release_authorized"])
        self.assertEqual(r["waivers"],0)
    def test_newer_fix(self):
        self.check_status({"status":"resolved","fixed_version":"1:2.0-2"},"TRACKER_REPORTS_NEWER_FIX")
    def test_installed_fix_no_waiver(self):
        self.check_status({"status":"resolved","fixed_version":"1:2.0-1"},"TRACKER_REPORTS_INSTALLED_FIXED")
    def test_missing_and_open(self):
        self.check_status({},"TRACKER_COVERAGE_MISSING")
        self.check_status({"status":"open"},"TRACKER_STATUS_REQUIRES_REVIEW")
    def test_version_mismatch(self):
        with self.assertRaises(ValueError):
            compare(self.triage,{"libsample":("0.1","sample","0.1")},{"sample":{}})
