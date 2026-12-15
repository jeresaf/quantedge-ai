import unittest
from deployment.comparison_coverage import assess

class ComparisonCoverageTest(unittest.TestCase):
    def test_warning_requires_review(self):
        r = assess({"Metadata":{"OS":{"Family":"alpine","Name":"3.25.0"}}},
                   "WARN This OS version is not on the EOL list")
        self.assertEqual(r["coverage"], "WARNING_REQUIRES_REVIEW")
        self.assertFalse(r["release_authorized"])

    def test_no_warning_is_not_clearance(self):
        r = assess({}, "INFO detected OS")
        self.assertEqual(r["coverage"], "UNVERIFIED")
        self.assertFalse(r["independent_coverage_verified"])
        self.assertFalse(r["production_admission"])
