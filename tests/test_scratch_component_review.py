import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
from deployment.scratch_file_inventory import inventory
from deployment.scratch_component_review import assess

class ScratchComponentsTests(unittest.TestCase):
    def test_native_inventory_and_blockers(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"lib").mkdir()
            raw=b"\x7fELFfixture"
            (root/"lib/a.so").write_bytes(raw)
            (root/"other").write_bytes(raw)
            h=hashlib.sha256(raw).hexdigest()
            m=[{"path":"/lib/a.so","sha256":h},{"path":"/other","sha256":h}]
            inv={"files":inventory(root,m)}
            source="P:a\nV:1-r0\no:a\nF:lib\nR:a.so\n\nP:b\nV:1-r0\n"
            sec={"findings":[{"id":"CVE-test","package":"b","version":"1-r0","observations":[{"severity":"HIGH"}]}],"blocking_occurrences":1}
            r=assess(source,m,inv,sec)
            self.assertEqual(r["unattributed_native_count"],1)
            self.assertEqual(r["inherited_blockers"][0]["status"],"NO_SOURCE_PATH_MATCHES_REQUIRES_REVIEW")
            self.assertFalse(r["release_authorized"])
            with self.assertRaises(ValueError):
                assess(source,m,{"files":inv["files"][:1]},sec)
            (root/"other").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                inventory(root,m)
