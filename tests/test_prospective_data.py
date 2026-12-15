import unittest
from quantedge.prospective_data import contract, fixture, manifest, review, qualification, ASSETS

class ProspectiveDataTests(unittest.TestCase):
    def test_policy(self):
        p=contract()
        self.assertEqual(p["approved_real_sources"],[])
        self.assertIsNone(p["evaluation_window"])
        self.assertFalse(p["real_data_acquisition_authorized"])
        self.assertFalse(p["holdout_release_authorized"])

    def test_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual(len(r["cases"]),13)
        self.assertEqual(sum(x["result"]["status"]=="BLOCKED" for x in r["cases"]),11)
        self.assertFalse(r["real_data_acquired"])
        self.assertEqual(r["economic_evaluations"],0)

    def test_manifest_binding(self):
        a,b=ASSETS
        for sha in ("0"*64,manifest(b)["sha256"],None):
            with self.subTest(sha=sha):
                with self.assertRaises(ValueError):
                    review(a,fixture(a),sha)
        self.assertEqual(review(a,fixture(b),manifest(a)["sha256"])["status"],"BLOCKED")

    def test_malformed_rows(self):
        a=ASSETS[0]
        for bad in (None,[],dict(fixture(a)[0],price=100),
                    dict(fixture(a)[0],open_hour=True),dict(fixture(a)[0],revision=-1)):
            with self.subTest(bad=bad):
                rows=fixture(a)
                rows[0]=bad
                with self.assertRaises(ValueError):
                    review(a,rows,manifest(a)["sha256"])
        with self.assertRaises(ValueError):
            review(a,fixture(a)+fixture(a),manifest(a)["sha256"])
