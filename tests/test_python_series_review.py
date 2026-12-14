import unittest
from deployment.python_series_review import compare, findings, package_delta, verify_pin, PINS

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

    def test_package_delta_preserves_version_and_architecture(self):
        r=package_delta("a\t1\tx86_64\nb\t1\tx86_64\nc\t1\tx86_64\n",
                        "a\t2\tx86_64\nb\t1\tx86_64\nd\t1\tx86_64\n")
        self.assertEqual(r["identical_count"],1)
        self.assertEqual(r["removed"],["c"])
        self.assertEqual(r["added"],["d"])
        self.assertEqual(r["changed"][0]["name"],"a")
    def test_duplicate_package_rejected(self):
        with self.assertRaises(ValueError):
            package_delta("a\t1\tx86_64\na\t2\tx86_64","a\t1\tx86_64")
    def test_pin_and_layer_ancestry(self):
        base={"Os":"linux","Architecture":"amd64","RepoDigests":[PINS["314"]],
              "Id":"base","RootFS":{"Layers":["a"]}}
        child={**base,"Id":"child","RootFS":{"Layers":["a","b"]}}
        build={"resolved_base":PINS["314"]}
        self.assertTrue(verify_pin("314",build,[base,child])["layer_prefix_verified"])
        with self.assertRaises(ValueError):
            verify_pin("314",{"resolved_base":PINS["313"]},[base,child])
        with self.assertRaises(ValueError):
            verify_pin("314",build,[base,{**child,"RootFS":{"Layers":["x","b"]}}])
