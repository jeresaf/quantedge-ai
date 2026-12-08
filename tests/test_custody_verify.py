from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from hashlib import sha256
import json
import unittest
from quantedge.custody_export import bundle
from quantedge.custody_verify import verify_bundle
from quantedge.experiment_registry import canonical,digest

class CustodyVerifyTests(unittest.TestCase):
    def test_tampering_and_independent_manifest(self):
        with TemporaryDirectory() as t:
            root=Path(t);source=root/"source";source.mkdir();trusted=root/"trusted";trusted.mkdir()
            items=[]
            for i in (1,2,3):
                b=str(i).encode();(source/(str(i)+".zip")).write_bytes(b)
                items.append({"id":i,"sha256":sha256(b).hexdigest()})
            (trusted/"research-artifacts-v1.json").write_text(canonical(items))
            for n in ("research-program-v1.json","workflow-inventory-v1.json"): (trusted/n).write_text("{}")
            review={"reviewed_attempts":118};recon={"explicit_logged_evaluation_executions":706}
            with patch("quantedge.custody_export.run",return_value=review),patch("quantedge.custody_export.catalog",return_value={}),patch("quantedge.custody_export.summarize",return_value=recon):
                out=root/"bundle";bundle(source,out,trusted)
            with patch("quantedge.custody_verify.run",return_value=review),patch("quantedge.custody_verify.catalog",return_value={}),patch("quantedge.custody_verify.summarize",return_value=recon):
                self.assertEqual(verify_bundle(out,trusted)["verified_files"],8)
                with self.assertRaises(ValueError): verify_bundle(out,out)
                extra=out/"extra";extra.touch()
                with self.assertRaisesRegex(ValueError,"inventory"): verify_bundle(out,trusted)
                extra.unlink()
                (out/"1.zip").write_bytes(b"tampered")
                with self.assertRaisesRegex(ValueError,"digest"): verify_bundle(out,trusted)
                (out/"1.zip").write_bytes(b"1")
                (out/"research-program-v1.json").write_text('{"changed":true}')
                with self.assertRaisesRegex(ValueError,"trusted manifest"): verify_bundle(out,trusted)
