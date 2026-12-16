import unittest
from quantedge import phase19_inventory as i,phase19_integration as c

class InventoryTests(unittest.TestCase):
    def test_tree_parse(self):
        raw=b"100644 blob "+b"1"*40+b"\tquantedge/example.py\0"
        self.assertEqual(i.tree(raw)["quantedge/example.py"]["git_oid"],"1"*40)
        with self.assertRaises(ValueError):i.tree(raw+raw)
    def test_unsafe_tree(self):
        for path in (b"../secret",b"/absolute",b"a//b"):
            with self.assertRaises(ValueError):i.tree(b"100644 blob "+b"1"*40+b"\t"+path+b"\0")
    def test_historical_and_external_boundaries(self):
        self.assertEqual(set(i.BASELINES),set(i.REQUIREMENTS))
        self.assertEqual(len(i.BLOCKERS),9)
        self.assertEqual(i.AUTHORITY["promotion"],"BLOCKED")
    def test_denied_guard_requires_exception(self):
        self.assertTrue(c.denied(lambda: (_ for _ in ()).throw(PermissionError()),PermissionError))
        with self.assertRaises(ValueError):c.denied(lambda:None,PermissionError)
