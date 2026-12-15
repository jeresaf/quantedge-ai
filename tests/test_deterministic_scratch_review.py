import unittest
from deployment.deterministic_scratch_review import compare

class DeterministicScratchTests(unittest.TestCase):
    def test_equal_payload(self):
        rows={"/a":{"sha256":"a"}}
        r=compare(rows,rows,rows,"same","same")
        self.assertEqual(r["status"],"PAYLOAD_REPRODUCIBLE")
        self.assertFalse(r["release_authorized"])
    def test_same_files_but_different_config(self):
        rows={"/a":{"sha256":"a"}}
        self.assertEqual(compare(rows,rows,rows,"a","b")["status"],"PAYLOAD_REPRODUCIBILITY_UNVERIFIED")
    def test_matching_rebuilds_do_not_hide_original_difference(self):
        a={"/a":{"sha256":"a"}}
        b={"/a":{"sha256":"b"}}
        r=compare(a,b,b,"same","same")
        self.assertEqual(r["original_filesystem_differences"],["/a"])
        self.assertEqual(r["status"],"PAYLOAD_REPRODUCIBILITY_UNVERIFIED")
