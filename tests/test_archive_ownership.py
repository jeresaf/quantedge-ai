from datetime import date
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge.archive_backup import backup
from quantedge.bulk_data import collect
from quantedge.supervisor_lock import ownership
from test_market_data import fixture

DAY=date(2024,12,31)

def holder(root,entered,release):
    def fetch(spec):
        entered.set()
        if not release.wait(20):
            raise TimeoutError("fixture release missing")
        return fixture(spec)
    report=collect("BTCUSDT","1h",DAY,DAY,root,fetch=fetch,sleep=lambda _:None)
    if not report["complete"]:
        raise RuntimeError("fixture acquisition failed")

class ArchiveOwnershipTests(unittest.TestCase):
    def test_competing_process_and_backup_cannot_enter(self):
        with TemporaryDirectory() as tmp:
            base=Path(tmp)
            root=base/"archive"
            ctx=get_context("fork")
            entered,release=ctx.Event(),ctx.Event()
            child=ctx.Process(target=holder,args=(root,entered,release))
            child.start()
            try:
                self.assertTrue(entered.wait(10))
                def forbidden(spec):
                    self.fail("contending collector fetched")
                with self.assertRaisesRegex(RuntimeError,"supervisor already active"):
                    collect("BTCUSDT","1h",DAY,DAY,root,fetch=forbidden)
                with self.assertRaisesRegex(RuntimeError,"supervisor already active"):
                    backup(root,base/"blocked")
                self.assertFalse((base/"blocked").exists())
            finally:
                release.set()
                child.join(20)
                if child.is_alive():
                    child.kill()
                    child.join(5)
            self.assertEqual(child.exitcode,0)
            report=collect("BTCUSDT","1h",DAY,DAY,root,fetch=forbidden)
            self.assertTrue(report["complete"])
            self.assertEqual(report["days"][0]["status"],"REUSED_VERIFIED")
            backup(root,base/"backup")
            self.assertTrue((base/"backup"/"backup-manifest.json").is_file())

    def test_unsafe_catalog_and_root_rejected_before_fetch(self):
        with TemporaryDirectory() as tmp:
            base=Path(tmp)
            root=base/"archive"
            root.mkdir()
            link=base/"link"
            link.symlink_to(root,target_is_directory=True)
            (root/"catalog.sqlite3").symlink_to(base/"missing.sqlite3")
            def forbidden(spec):
                self.fail("unsafe collector fetched")
            for path in (root,link):
                with self.assertRaises(ValueError):
                    collect("BTCUSDT","1h",DAY,DAY,path,fetch=forbidden)
            self.assertFalse((base/"missing.sqlite3").exists())
