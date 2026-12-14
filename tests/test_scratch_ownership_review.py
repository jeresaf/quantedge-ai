import unittest
from deployment.scratch_ownership_review import assess

class ScratchOwnershipTests(unittest.TestCase):
    def test_source_ownership_not_admission(self):
        r=assess("P:busybox\nF:bin\nR:busybox\n\nP:sqlite-libs\nF:usr/lib\nR:libsqlite.so\n",
                 [{"path":"/usr/lib/libsqlite.so"},{"path":"/usr/local/bin/python"}])
        self.assertEqual(r["source_packages_without_path_matches"],["busybox"])
        self.assertEqual(r["unowned_paths"],["/usr/local/bin/python"])
        self.assertTrue(r["source_blockers_inherited"])
        self.assertFalse(r["release_authorized"])
    def test_duplicate_paths_rejected(self):
        with self.assertRaises(ValueError):
            assess("P:p\nF:bin\nR:x\n",[{"path":"/bin/x"},{"path":"/bin/x"}])
