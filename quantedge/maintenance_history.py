"""Trusted local maintenance journal; not independent or tamper-proof custody."""
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
from .signed_budget import current

MAX_CYCLES = 100000
DEFAULT_FREE_BYTES = 512 * 1024 * 1024
# One archive can produce compressed, normalized and temporary copies.
PER_DAY_RESERVE = 128 * 1024 * 1024

def require_space(root, days, minimum=DEFAULT_FREE_BYTES):
    if type(minimum) is not int or not DEFAULT_FREE_BYTES <= minimum <= 1024**4:
        raise ValueError("invalid minimum free space")
    if type(days) is not int or not 1 <= days <= 31:
        raise ValueError("invalid storage projection")
    if shutil.disk_usage(root).free < minimum + days*PER_DAY_RESERVE:
        raise OSError("archive free-space reserve would be breached")

class History:
    def __init__(self, root):
        self.path = Path(root)/"maintenance.sqlite3"
        if self.path.is_symlink() or (self.path.exists() and not self.path.is_file()):
            raise ValueError("unsafe maintenance history")
        with closing(self.connect()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS cycle (
                id INTEGER PRIMARY KEY, symbol TEXT NOT NULL, interval TEXT NOT NULL,
                first_day TEXT NOT NULL, last_day TEXT NOT NULL,
                started TEXT NOT NULL, ended TEXT,
                outcome TEXT NOT NULL CHECK(outcome IN ('RUNNING','COMPLETE','INCOMPLETE','ERROR','INTERRUPTED')),
                acquired INTEGER NOT NULL DEFAULT 0, reused INTEGER NOT NULL DEFAULT 0,
                failed INTEGER NOT NULL DEFAULT 0)""")

    def connect(self):
        return sqlite3.connect(self.path, timeout=15)

    def recover(self):
        # Caller must hold exclusive cooperative archive ownership.
        with closing(self.connect()) as db, db:
            db.execute("UPDATE cycle SET outcome='INTERRUPTED', ended=? WHERE outcome='RUNNING'",
                       (current().isoformat(),))

    def start(self, symbol, interval, first, last):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT count(*) FROM cycle").fetchone()[0] >= MAX_CYCLES:
                raise RuntimeError("maintenance history capacity reached")
            return db.execute("""INSERT INTO cycle(symbol,interval,first_day,last_day,started,outcome)
                VALUES (?,?,?,?,?,'RUNNING')""",
                (symbol,interval,first.isoformat(),last.isoformat(),current().isoformat())).lastrowid

    def finish(self, cid, outcome, counts):
        if outcome not in ("COMPLETE","INCOMPLETE","ERROR"):
            raise ValueError("invalid maintenance outcome")
        with closing(self.connect()) as db, db:
            cur = db.execute("""UPDATE cycle SET ended=?,outcome=?,acquired=?,reused=?,failed=?
                WHERE id=? AND outcome='RUNNING'""",
                (current().isoformat(),outcome,counts.get("ACQUIRED",0),
                 counts.get("REUSED_VERIFIED",0),counts.get("FAILED",0),cid))
            if cur.rowcount != 1:
                raise RuntimeError("maintenance cycle state conflict")

def health(root):
    path = Path(root)/"maintenance.sqlite3"
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing or unsafe maintenance history")
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("BEGIN")
        db.row_factory=sqlite3.Row
        counts=dict(db.execute("SELECT outcome,count(*) FROM cycle GROUP BY outcome").fetchall())
        row=db.execute("SELECT * FROM cycle ORDER BY id DESC LIMIT 1").fetchone()
    return {"counts":counts,"latest":dict(row) if row else None,
            "production_admission":False,"promotion":"BLOCKED"}
