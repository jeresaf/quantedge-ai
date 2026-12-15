import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from deployment.assemble_scratch_runtime import TK_EXTENSION,prune_unavailable_tk
from deployment.scratch_headless_review import assess

class HeadlessReviewTests(unittest.TestCase):
    def test_exact_omission(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            path=root/TK_EXTENSION.lstrip("/")
            path.parent.mkdir(parents=True)
            path.write_bytes(b"\x7fELFfixture")
            other=path.parent/"other.so"
            other.write_bytes(b"\x7fELFother")
            prune_unavailable_tk(root)
            self.assertFalse(path.exists())
            self.assertTrue(other.exists())
            with self.assertRaises(ValueError):
                prune_unavailable_tk(root)
    def test_symlink_rejected(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            path=root/TK_EXTENSION.lstrip("/")
            path.parent.mkdir(parents=True)
            other=root/"other"
            other.write_bytes(b"\x7fELFfixture")
            path.symlink_to(other)
            with self.assertRaises(ValueError):
                prune_unavailable_tk(root)
            self.assertTrue(other.exists())
    def test_review_never_authorizes(self):
        native={"native_files":[],"native_count":102,"dependency_count":126,
                "missing_name_matches":[],"multiple_name_matches":[],"missing_interpreters":[]}
        r=assess([],native,"a"*64,True)
        self.assertEqual(r["status"],"PASS")
        self.assertFalse(r["release_authorized"])
        with self.assertRaises(ValueError):
            assess([],native,"a"*64,False)
        with self.assertRaises(ValueError):
            assess([{"path":TK_EXTENSION}],native,"a"*64,True)
        with self.assertRaises(ValueError):
            assess([],{**native,"missing_name_matches":[{"needed":"missing.so"}]},"a"*64,True)
