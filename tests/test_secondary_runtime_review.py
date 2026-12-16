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

    def test_debian_explicit_family(self):
        r=assess("libc6:amd64\t2.41\tamd64\npasswd\t1:4.17.5\tamd64\n",
                 {"artifacts":[{"type":"deb","name":"libc6","version":"2.41"},
                               {"type":"binary","name":"passwd","version":"1:4.17.5"}]},
                 {"matches":[]},package_type="deb")
        self.assertEqual(r["deb_count"],2)
        self.assertEqual(r["syft_deb_count"],1)
        self.assertEqual(r["missing_from_syft"],[("passwd","1:4.17.5")])
        self.assertEqual(r["coverage"],"UNVERIFIED")
    def test_wrong_family_not_counted(self):
        for family in ("apk","deb"):
            wrong="deb" if family=="apk" else "apk"
            with self.assertRaises(ValueError):
                assess("a\t1\tamd64\n",{"artifacts":[{"type":wrong,"name":"a","version":"1"}]},
                       {"matches":[]},package_type=family)
