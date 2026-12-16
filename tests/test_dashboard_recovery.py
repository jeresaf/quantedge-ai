from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from quantedge import dashboard_recovery as d,operational_audit as a

class DashboardRecoveryTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name);self.config=a.identity("1"*64,"2"*64,"3"*64)
        for n in d.NAMES:
            p=self.root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b"fixture")
        self.summary={"audit_head":"4"*64,"production_admission":False}
    def test_exact_inventory_excludes_credentials(self):
        self.assertEqual(len(d.inventory(self.root)),17)
        (self.root/"server").mkdir();(self.root/"server/key").write_text("secret")
        self.assertNotIn("server/key",d.inventory(self.root))
        (self.root/"audit/extra").touch()
        with self.assertRaises(ValueError):d.inventory(self.root)
    def test_unpack_checks_exact_manifest_and_bytes(self):
        files=d.inventory(self.root)
        raw=(d.canonical(d.manifest(files,self.config,self.summary))+"\n").encode()
        package=self.root/"package.tar";d.write_tar(package,files,raw)
        dst=self.root/"restored";dst.mkdir()
        with patch.object(d,"review",return_value=self.summary):
            self.assertEqual(d.unpack(package,dst,d.sha(raw),self.config,"4"*64),self.summary)
        self.assertEqual(d.inventory(dst),files)
    def test_unexpected_member_denied(self):
        files=d.inventory(self.root)
        raw=(d.canonical(d.manifest(files,self.config,self.summary))+"\n").encode()
        package=self.root/"package.tar";d.write_tar(package,dict(files,**{"../escape":b"bad"}),raw)
        dst=self.root/"restored";dst.mkdir()
        with self.assertRaises(ValueError):d.unpack(package,dst,d.sha(raw),self.config,"4"*64)
        self.assertFalse((self.root/"escape").exists())
    def test_wrong_cipher_pin_and_existing_destination(self):
        cipher=self.root/"cipher";cipher.write_bytes(b"cipher")
        with self.assertRaisesRegex(ValueError,"ciphertext pin mismatch"):
            d.restore(cipher,self.root/"fresh",self.config,"4"*64,self.root/"key","0"*64,"0"*64)
        with self.assertRaisesRegex(ValueError,"exclusive"):
            d.restore(cipher,self.root,self.config,"4"*64,self.root/"key","0"*64,"0"*64)
    def test_symlink_member_denied(self):
        p=self.root/d.NAMES[0];p.unlink();p.symlink_to(self.root/d.NAMES[1])
        with self.assertRaises(ValueError):d.inventory(self.root)
