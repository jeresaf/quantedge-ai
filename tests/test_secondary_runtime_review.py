import unittest
from deployment.secondary_runtime_review import assess

class SecondaryReviewTests(unittest.TestCase):
    def test_inventory_disagreement(self):
        r=assess("a\t1\tx86_64\nb\t2\tx86_64\n",
                 {"artifacts":[{"type":"apk","name":"a","version":"1"}]},
                 {"matches":[]})
        self.assertEqual(r["missing_from_syft"],[("b","2")])
        self.assertFalse(r["release_authorized"])
    def test_empty_inventory_rejected(self):
        with self.assertRaises(ValueError):
            assess("a\t1\tx86_64\n",{"artifacts":[]},{"matches":[]})
    def test_findings_retained(self):
        r=assess("a\t1\tx86_64\n",{"artifacts":[{"type":"apk","name":"a","version":"1"}]},
                 {"matches":[{"vulnerability":{"id":"CVE-fixture","severity":"High"},"artifact":{"name":"a","version":"1"}}]})
        self.assertEqual(r["grype_match_count"],1)
        self.assertFalse(r["production_admission"])
