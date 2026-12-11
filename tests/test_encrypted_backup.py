from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess
import unittest
from deployment.custody_fixture import classic_key
from quantedge.archive_backup import backup
from quantedge.bulk_data import collect
from quantedge.encrypted_backup import encrypt,restore
from quantedge.research_data import pins
from test_market_data import fixture

@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"),"age tools required")
class EncryptedBackupTests(unittest.TestCase):
    def key(self,root,name):
        path=root/name
        recipient=classic_key(path)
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
            with self.assertRaises(ValueError):
                encrypt(root/"snapshot",root/"unsupported.age",recipient="age1pq1"+"q"*1900,expected_sha256=expected)
            self.assertFalse((root/"unsupported.age").exists())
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

    def test_research_roundtrip_preserves_budget(self):
        from datetime import timedelta
        import test_research_worker as worker
        from quantedge.research_queue import Queue,LEASE_SECONDS
        from quantedge.research_backup import backup as research_snapshot
        from quantedge.scheduler_evidence import reconcile
        from quantedge.signed_budget import current
        class Signer(unittest.TestCase):
            grant=worker.WorkerTests.grant
            envelope=worker.WorkerTests.envelope
        worker.WorkerTests.setUpClass.__func__(Signer)
        try:
            with TemporaryDirectory() as tmp:
                root=Path(tmp)
                signer=Signer()
                q=Queue(root/"source",signer.policy)
                at=current()
                q.submit(signer.envelope(at),at=at)
                q.claim(at=at)
                q.recover(at=at+timedelta(seconds=LEASE_SECONDS))
                expected=research_snapshot(q,root/"snapshot")
                key,recipient=self.key(root,"identity.txt")
                encrypted=root/"research.age"
                encrypt(root/"snapshot",encrypted,recipient=recipient,expected_sha256=expected)
                restore(encrypted,root/"restored",identity=key,expected_sha256=expected,policy=signer.policy)
                restored=Queue(root/"restored",signer.policy)
                self.assertEqual(reconcile(restored)["reserved"],7)
                with self.assertRaises(PermissionError):
                    restored.claim()
        finally:
            Signer.doClassCleanups()
