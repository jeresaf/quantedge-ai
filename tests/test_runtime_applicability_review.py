import unittest
from deployment.runtime_applicability_review import assess

class ApplicabilityTests(unittest.TestCase):
    def test_path_absence_does_not_waive(self):
        r=assess({"executables":{"sqlite3":None}},
                 {"blockers":[{"id":"CVE-2026-119586","origin":"sqlite"}]},
                 {"rows":[]})
        self.assertEqual(r["findings"][0]["status"],"SQLITE_CLI_NOT_ON_PATH_REQUIRES_FURTHER_PROOF")
        self.assertEqual(r["waivers"],0)
        self.assertFalse(r["release_authorized"])
    def test_zero_marker_not_clearance(self):
        r=assess({"executables":{}},{"blockers":[]},
                 {"rows":[{"package":"p","origin":"p","advisory_ids":["CVE-fixture"],
                           "status":"ZERO_THRESHOLD_REQUIRES_REVIEW"}]})
        self.assertEqual(len(r["zero_markers"]),1)
        self.assertEqual(r["verified_not_affected"],0)
        self.assertFalse(r["production_admission"])
