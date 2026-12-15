"""Same-host regression only, never proof of independent physical custody."""
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess
import unittest
from deployment.custody_fixture import classic_key
from deployment.encrypted_host_transfer import export_bundle,recover_bundle

@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen") and shutil.which("openssl"),"native custody tools required")
class EncryptedHostTransferTests(unittest.TestCase):
    def test_transfer_and_rejections(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)
            key=p/"identity.txt"
            recipient=classic_key(key)
            wrong=p/"wrong.txt"
            classic_key(wrong)
            commit="a"*40
            result=export_bundle(p/"bundle",recipient,commit)
            sha=result["receipt_sha256"]
            self.assertEqual({x.name for x in (p/"bundle").iterdir()},
                             {"research.age","archive.age","policy.json","receipt.json"})
            for name,identity,receipt,revision,error in (
                ("wrong-key",wrong,sha,commit,subprocess.CalledProcessError),
                ("wrong-receipt",key,"0"*64,commit,ValueError),
                ("wrong-commit",key,sha,"b"*40,ValueError)):
                with self.assertRaises(error):
                    recover_bundle(p/"bundle",p/name,identity,receipt,revision)
                self.assertFalse((p/name).exists())
            cipher=p/"bundle"/"archive.age"
            original=cipher.read_bytes()
            cipher.write_bytes(original[:-1]+bytes([original[-1]^1]))
            with self.assertRaises(ValueError):
                recover_bundle(p/"bundle",p/"tampered",key,sha,commit)
            self.assertFalse((p/"tampered").exists())
            cipher.write_bytes(original)
            r=recover_bundle(p/"bundle",p/"restored",key,sha,commit)
            self.assertEqual(r["status"],"PASS")
            self.assertEqual(r["physical_independence"],"UNVERIFIED")
            self.assertEqual(r["summaries"]["research"]["reserved"],7)
            self.assertEqual(r["summaries"]["archive"]["pins"],4)
            self.assertFalse(r["release_authorized"])
            with self.assertRaises(FileExistsError):
                recover_bundle(p/"bundle",p/"restored",key,sha,commit)
