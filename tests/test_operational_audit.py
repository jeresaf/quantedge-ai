from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import sqlite3
import unittest
from quantedge import operational_audit as a

class OperationalAuditTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"audit.db";self.config=a.identity("1"*64,"2"*64,"3"*64)
        a.create(self.path,self.config)
    def test_restart_and_redaction(self):
        a.append(self.path,self.config,"GET","/unknown?secret=x","viewer",404)
        a.append(self.path,self.config,"TRANSPORT","TLS",None,0)
        a.append(self.path,self.config,"TRANSPORT","TLS",None,0)
        a.append(self.path,self.config,"POST","/operations",None,405)
        r=a.snapshot(self.path,self.config)
        self.assertEqual(r["total"],4)
        self.assertEqual(r["events"][0]["route"],"UNRECOGNIZED")
        self.assertNotIn("secret",str(r))
        self.assertEqual(r["alerts"],["TLS_DENIALS","WRITE_DENIED"])
        self.assertEqual(a.snapshot(self.path,self.config),r)
    def test_concurrent_append(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            rows=list(pool.map(lambda _:a.append(self.path,self.config,"GET","/","viewer",200),range(8)))
        self.assertEqual(sorted(x["sequence"] for x in rows),list(range(1,9)))
        self.assertEqual(a.snapshot(self.path,self.config)["total"],8)
    def test_bad_pin_and_tamper_denied(self):
        with self.assertRaises(ValueError):a.snapshot(self.path,a.identity("4"*64,"2"*64,"3"*64))
        a.append(self.path,self.config,"GET","/","viewer",200)
        with closing(sqlite3.connect(self.path)) as db,db:db.execute("UPDATE event SET record='{}'")
        with self.assertRaises((ValueError,KeyError)):a.append(self.path,self.config,"GET","/","viewer",200)
    def test_capacity_never_overwrite(self):
        with patch.object(a,"MAX_EVENTS",2):
            path=self.path.with_name("limited.db");cfg=a.identity("1"*64,"2"*64,"3"*64)
            a.create(path,cfg)
            for _ in range(2):a.append(path,cfg,"GET","/","viewer",200)
            before=a.snapshot(path,cfg)
            with self.assertRaises(ValueError):a.append(path,cfg,"GET","/","viewer",200)
            self.assertEqual(a.snapshot(path,cfg),before)
    def test_private_permissions_and_exclusive_creation(self):
        with self.assertRaises(FileExistsError):a.create(self.path,self.config)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):a.snapshot(self.path,self.config)
