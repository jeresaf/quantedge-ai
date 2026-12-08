from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from hashlib import sha256
import json
import unittest
from quantedge.custody_export import bundle
from quantedge.experiment_registry import canonical,digest

class CustodyExportTests(unittest.TestCase):
    def test_verified_copy_and_fresh_destination(self):
        with TemporaryDirectory() as t:
            root=Path(t);source=root/"source";source.mkdir();evidence=root/"evidence";evidence.mkdir()
            (source/"1.zip").write_bytes(b"fixture")
            (evidence/"research-artifacts-v1.json").write_text(canonical([{"id":1,"sha256":sha256(b"fixture").hexdigest()}]))
            for name in ("research-program-v1.json","workflow-inventory-v1.json"): (evidence/name).write_text("{}")
            # Isolate transport/copy mechanics; real archive review is separately hosted.
            with patch("quantedge.custody_export.run",return_value={"reviewed_attempts":118}),patch("quantedge.custody_export.catalog",return_value={}),patch("quantedge.custody_export.summarize",return_value={"explicit_logged_evaluation_executions":706}):
                out=root/"bundle";index=bundle(source,out,evidence)
                self.assertEqual((out/"1.zip").read_bytes(),b"fixture")
                self.assertEqual(index["external_custody"],"NOT_ESTABLISHED")
                saved=json.loads((out/"bundle-index.json").read_bytes());h=saved.pop("sha256")
                self.assertEqual(h,digest(saved))
                for row in saved["files"]:
                    self.assertEqual(sha256((out/row["name"]).read_bytes()).hexdigest(),row["sha256"])
                with self.assertRaises(ValueError): bundle(source,out,evidence)
                (source/"1.zip").write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError,"changed during copy"): bundle(source,root/"bad",evidence)
                self.assertFalse((root/"bad").exists())
