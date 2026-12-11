from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge.archive_backup import backup,restore
from quantedge.bulk_data import collect,verified_snapshot
from quantedge.market_data import ArchiveSpec,retain
from quantedge.market_maintenance import run
from quantedge.maintenance_history import History,health
from quantedge.research_data import pins
from test_market_data import fixture

class ArchiveBackupTests(unittest.TestCase):
    first=date(2024,12,31)
    last=date(2025,1,1)

    def prepare(self,root):
        report=collect("BTCUSDT","1h",self.first,self.last,root,fetch=fixture,sleep=lambda _:None)
        self.assertTrue(report["complete"])
        return report

    def test_backup_restore_and_read_only_pins(self):
        with TemporaryDirectory() as tmp:
            base=Path(tmp)
            root=base/"source"
            report=self.prepare(root)
            history=History(root)
            cid=history.start("BTCUSDT","1h",self.first,self.last)
            history.finish(cid,"COMPLETE",{"ACQUIRED":2})
            expected=backup(root,base/"backup")
            summary=restore(base/"backup",base/"restored",expected_sha256=expected)
            restored=base/"restored"
            self.assertEqual((summary["pins"],summary["datasets"]),(2,2))
            self.assertEqual(pins(root,"BTCUSDT","1h",self.first,self.last),
                             pins(restored,"BTCUSDT","1h",self.first,self.last))
            self.assertEqual(health(root),health(restored))
            for day in report["days"]:
                spec=ArchiveSpec("BTCUSDT","1h",date.fromisoformat(day["day"]))
                verified_snapshot(restored,spec,day["dataset_id"])
            spec=ArchiveSpec("BTCUSDT","1h",self.first)
            with self.assertRaises(PermissionError):
                retain(spec,*fixture(spec),restored)
            with self.assertRaises(PermissionError):
                collect("BTCUSDT","1h",self.first,self.last,restored,fetch=fixture)
            with self.assertRaises(PermissionError):
                run("BTCUSDT","1h",self.first,restored,today=lambda:date(2025,1,3))
            with self.assertRaises(FileExistsError):
                restore(base/"backup",restored,expected_sha256=expected)

    def test_wrong_digest_and_corrupt_member(self):
        with TemporaryDirectory() as tmp:
            base=Path(tmp)
            report=self.prepare(base/"source")
            expected=backup(base/"source",base/"backup")
            with self.assertRaises(ValueError):
                restore(base/"backup",base/"wrong",expected_sha256="0"*64)
            self.assertFalse((base/"wrong").exists())
            target=base/"backup"/report["days"][0]["dataset_id"]/"candles.jsonl"
            target.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                restore(base/"backup",base/"bad",expected_sha256=expected)
            self.assertFalse((base/"bad").exists())

    def test_unfinished_and_unassociated_rejected(self):
        with TemporaryDirectory() as tmp:
            base=Path(tmp)
            root=base/"source"
            self.prepare(root)
            history=History(root)
            cid=history.start("BTCUSDT","1h",self.first,self.last)
            with self.assertRaises(PermissionError):
                backup(root,base/"busy")
            history.finish(cid,"ERROR",{})
            spec=ArchiveSpec("ETHUSDT","1h",self.first)
            retain(spec,*fixture(spec),root)
            with self.assertRaises(ValueError):
                backup(root,base/"orphan")
            self.assertFalse((base/"orphan").exists())
