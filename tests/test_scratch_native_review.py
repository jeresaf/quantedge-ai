import unittest
from deployment.scratch_native_review import parse_readelf,assess,resolve

class NativeReviewTests(unittest.TestCase):
    def test_parse(self):
        r=parse_readelf("""Machine: Advanced Micro Devices X86-64
[Requesting program interpreter: /lib/loader.so]
 0x1 (NEEDED) Shared library: [liba.so]
 0x2 (SONAME) Library soname: [libb.so]
 0x3 (RUNPATH) Library runpath: [$ORIGIN]
""")
        self.assertEqual(r["needed"],["liba.so"])
        self.assertEqual(r["interpreter"],"/lib/loader.so")
        self.assertEqual(r["search_paths"],[{"tag":"RUNPATH","value":"$ORIGIN"}])
    def test_unparsed_needed_rejected(self):
        with self.assertRaises(ValueError):
            parse_readelf("(NEEDED) unexpected")
    def test_candidates_are_not_verified_loader_resolution(self):
        m=[{"path":"/lib/a.so.1","sha256":"a"},{"path":"/lib/a.so","link":"a.so.1"},
           {"path":"/usr/local/bin/python","sha256":"b"}]
        rows=[{"path":"/lib/a.so.1","soname":"a.so","needed":[],"interpreter":None,"source_packages":["a"]},
              {"path":"/usr/local/bin/python","soname":None,"needed":["a.so","missing.so"],"interpreter":"/lib/a.so","source_packages":[]}]
        r=assess(rows,m)
        self.assertEqual(r["missing_name_matches"],[{"file":"/usr/local/bin/python","needed":"missing.so"}])
        self.assertEqual(rows[1]["interpreter_candidate"],"/lib/a.so.1")
        self.assertEqual(r["python_tree_unattributed_count"],1)
        self.assertEqual(r["loader_resolution"],"UNVERIFIED")
        self.assertFalse(r["release_authorized"])
    def test_link_cycle(self):
        self.assertIsNone(resolve("/a",{"/a":{"link":"b"},"/b":{"link":"a"}}))
