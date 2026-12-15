import json
import unittest
from deployment.alpine_secdb_review import review

class AlpineSecdbTests(unittest.TestCase):
    installed = "P:libssl3\nV:3.5.10-r0\no:openssl\n\nP:other\nV:1-r0\n"
    def test_origin_matching_and_no_clearance(self):
        feed = json.dumps({"distroversion":"v3.25","reponame":"main",
            "packages":[{"pkg":{"name":"openssl","secfixes":{"3.5.11-r0":["CVE-fixture"]}}}]}).encode()
        r = review(self.installed,{"main":feed})
        self.assertEqual(r["matched_origins"],["openssl"])
        self.assertEqual(r["unmatched_origins"],["other"])
        self.assertEqual(r["feeds"]["community"]["status"],"UNAVAILABLE")
        self.assertEqual(r["version_comparison"],"NOT_PERFORMED")
        self.assertFalse(r["release_authorized"])
    def test_invalid_feed(self):
        r = review(self.installed,{"main":b'{}'})
        self.assertEqual(r["feeds"]["main"]["status"],"INVALID")
        self.assertFalse(r["production_admission"])
    def test_empty_inventory(self):
        with self.assertRaises(ValueError):
            review("",{})
