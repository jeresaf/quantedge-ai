import hashlib
import tempfile
import unittest
from pathlib import Path

from deployment.r7_advisory_scope_review import Evidence, inventory_paths, EXPECTED

class R7AdvisoryScopeTests(unittest.TestCase):
    def test_frozen_blocker_inventory(self):
        self.assertEqual(len(EXPECTED), 10)
        self.assertEqual(len({row[0] for row in EXPECTED}), 4)

    def test_exact_hash_and_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "input.json"
            p.write_bytes(b"{}")
            expected = hashlib.sha256(b"{}").hexdigest()
            e = Evidence(tmp)
            self.assertEqual(e.json("input.json", expected), {})
            p.write_bytes(b"{ }")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                e.json("input.json", expected)

    def test_path_escape_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data").write_bytes(b"x")
            (root / "alias").symlink_to(root / "data")
            h = hashlib.sha256(b"x").hexdigest()
            for path in ("../data", "/data", "alias"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    Evidence(root).read(path, h)

    def test_manifest_reconciliation(self):
        h = "a"*64
        manifest = [{"path":"/lib/libsqlite3.so", "sha256":h}]
        inventory = {"files":[{"path":"/lib/libsqlite3.so","kind":"elf","sha256":h}]}
        self.assertEqual(inventory_paths(manifest, inventory), {"/lib/libsqlite3.so"})
        with self.assertRaises(ValueError):
            inventory_paths(manifest, {"files":[]})
        with self.assertRaises(ValueError):
            inventory_paths(manifest, {"files":inventory["files"]*2})
        with self.assertRaises(ValueError):
            inventory_paths(manifest, {"files":[{"path":"/lib/libsqlite3.so","kind":"elf","sha256":"b"*64}]})

    def test_unsafe_manifest_path(self):
        with self.assertRaises(ValueError):
            inventory_paths([{"path":"/lib/../x","sha256":"a"*64}], {"files":[]})
