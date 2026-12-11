from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess
import unittest
from quantedge.archive_backup import backup
from quantedge.bulk_data import collect
from quantedge.encrypted_backup import encrypt,restore
from quantedge.research_data import pins
from test_market_data import fixture

@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"),"age tools required")
class EncryptedBackupTests(unittest.TestCase):
    def key(self,root,name):
        path=root/name
        subprocess.run(["age-keygen","-o",str(path)],check=True,capture_output=True)
        path.chmod(0o600)
        recipient=subprocess.check_output(["age-keygen","-y",str(path)],text=True).strip()
        return path,recipient

    def test_archive_roundtrip_and_rejections(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            first=date(2024,12,31)
            last=date(2025,1,1)
            report=collect("BTCUSDT","1h",first,last,root/"data",fetch=fixture,sleep=lambda _:None)
            self.assertTrue(report["complete"])
            expected=backup(root/"data",root/"snapshot")
            key,recipient=self.key(root,"identity.txt")
            wrong,_=self.key(root,"wrong.txt")
            encrypted=root/"snapshot.age"
            encrypt(root/"snapshot",encrypted,recipient=recipient,expected_sha256=expected)
            self.assertEqual(encrypted.stat().st_mode & 0o777,0o600)
            with self.assertRaises(FileExistsError):
                encrypt(root/"snapshot",encrypted,recipient=recipient,expected_sha256=expected)
            summary=restore(encrypted,root/"restored",identity=key,expected_sha256=expected)
            self.assertEqual(summary["pins"],2)
            self.assertEqual(pins(root/"data","BTCUSDT","1h",first,last),
                             pins(root/"restored","BTCUSDT","1h",first,last))
            for dest,identity,digest,error in (
                ("wrong-key",wrong,expected,subprocess.CalledProcessError),
                ("wrong-hash",key,"0"*64,ValueError)):
                with self.assertRaises(error):
                    restore(encrypted,root/dest,identity=identity,expected_sha256=digest)
                self.assertFalse((root/dest).exists())
            damaged=root/"damaged.age"
            raw=bytearray(encrypted.read_bytes())
            raw[-1]^=1
            damaged.write_bytes(raw)
            with self.assertRaises(subprocess.CalledProcessError):
                restore(damaged,root/"damaged",identity=key,expected_sha256=expected)
            self.assertFalse((root/"damaged").exists())
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                restore(encrypted,root/"unsafe",identity=key,expected_sha256=expected)
