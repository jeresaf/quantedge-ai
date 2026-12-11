from pathlib import Path
import importlib.util
import re
import unittest

ROOT=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location("release_inventory",ROOT/"deployment/release_inventory.py")
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class InventoryTests(unittest.TestCase):
    def build(self,packages="openssl\t3.0.1\tamd64\n",base="python@sha256:"+"a"*64):
        return module.build("b"*40,base,"sha256:"+"c"*64,packages,
                            [{"name":"pip","version":"25.1"}],"2026-01-01T00:00:00Z")

    def test_inventory(self):
        sbom,evidence=self.build()
        self.assertEqual(sbom["spdxVersion"],"SPDX-2.3")
        self.assertEqual(evidence["package_count"],2)
        self.assertEqual(len(sbom["relationships"]),2)
        self.assertFalse(evidence["production_admission"])
        self.assertEqual(evidence["vulnerability_verdict"],"NOT_EVALUATED")
        self.assertEqual(sbom,self.build()[0])

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            self.build(base="python:3.13-slim")
        with self.assertRaises(ValueError):
            self.build(packages="openssl\t1\tamd64\nopenssl\t1\tamd64\n")

    def test_workflow_actions_pinned(self):
        for workflow in (ROOT/".github/workflows").glob("*.yml"):
            for line in workflow.read_text().splitlines():
                match=re.match(r"\s*(?:-\s*)?uses:\s*([^\s#]+)",line)
                if match and not match[1].startswith("./"):
                    self.assertRegex(match[1],r"^[^@]+@[0-9a-f]{40}$",str(workflow))
