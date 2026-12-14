import unittest
from deployment.scratch_integrity_review import assess

class ScratchIntegrityTests(unittest.TestCase):
    def test_same_source(self):
        row={"kind":"file","sha256":"a","mode":420,"uid":0,"gid":0}
        r=assess({"/x":row},{"/x":row},{"/x":row},[{"path":"/x","sha256":"a"}])
        self.assertEqual(r["status"],"FILESYSTEM_COMPARISON_PASSED")
        self.assertFalse(r["release_authorized"])
    def test_tampering_and_metadata_change(self):
        row={"kind":"file","sha256":"a","mode":420}
        changed={**row,"sha256":"b"}
        r=assess({"/x":row},{"/x":changed},{"/x":{**changed,"mode":511}},
                 [{"path":"/x","sha256":"a"}])
        self.assertEqual(r["manifest_mismatches"],["/x"])
        self.assertEqual(r["repeat_filesystem_differences"],["/x"])
        self.assertEqual(r["status"],"FILESYSTEM_COMPARISON_REQUIRES_REVIEW")
    def test_unexpected_file_and_source_difference(self):
        row={"kind":"file","sha256":"a"}
        r=assess({}, {"/x":row,"/extra":row},{"/x":row,"/extra":row},
                 [{"path":"/x","sha256":"a"}])
        self.assertEqual(r["unexpected_non_directory_paths"],["/extra"])
        self.assertEqual(r["source_content_differences"],["/x"])
    def test_duplicate_manifest_rejected(self):
        with self.assertRaises(ValueError):
            assess({}, {}, {}, [{"path":"/x","sha256":"a"}]*2)
