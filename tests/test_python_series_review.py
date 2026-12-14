import unittest
from deployment.python_series_review import compare, findings

class PythonSeriesReviewTests(unittest.TestCase):
    def test_compare_across_versions_preserves_occurrences(self):
        old=[{"id":"CVE-a","package":"python","version":"3.13.18"}]*2
        new=[{"id":"CVE-a","package":"python","version":"3.14.11"},
             {"id":"CVE-b","package":"python","version":"3.14.11"}]
        r=compare(old,new)
        self.assertEqual(r["shared_id_package_occurrences"],1)
        self.assertEqual(r["baseline_only"][0]["occurrences"],1)
        self.assertEqual(r["candidate_only"][0]["id"],"CVE-b")
        self.assertTrue(r["absence_is_not_verified_fix"])
    def test_invalid_scan_rejected(self):
        with self.assertRaises(ValueError):
            findings({})
