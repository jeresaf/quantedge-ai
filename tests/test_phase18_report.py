import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from quantedge import phase18_report as p,operational_audit as a
from quantedge.experiment_registry import digest

class DeploymentReportTests(unittest.TestCase):
    def test_manifest_inventory_and_tamper(self):
        files={n:n.encode() for n in p.NAMES}
        files["SHA256SUMS"]="".join(p.sha(files[n])+"  ./"+n+"\n" for n in p.NAMES).encode()
        pin=p.sha(files["SHA256SUMS"]);p.manifest(files,pin)
        files["probe.json"]=b"modified"
        with self.assertRaises(ValueError):p.manifest(files,pin)
    def test_chain_reconstruction_and_resealed_summary_denial(self):
        config=a.identity("1"*64,"2"*64,"3"*64)
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"audit.db";a.create(path,config)
            a.append(path,config,"GET","/","viewer",200)
            r=a.snapshot(path,config);self.assertEqual(p.audit_chain(r,config),r)
            r["counts"]={"200":2}
            with self.assertRaises(ValueError):p.audit_chain(r,config)
    def test_directory_rejects_extra_member(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for n in (*p.NAMES,"SHA256SUMS"):(root/n).write_bytes(b"x")
            self.assertEqual(len(p.directory(root)),19)
            (root/"credentials.json").touch()
            with self.assertRaises(ValueError):p.directory(root)
    def test_wrong_archive_pin_denied(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"report.zip";path.write_bytes(b"invalid")
            with self.assertRaisesRegex(ValueError,"archive pin mismatch"):p.archive(path,"0"*64)
