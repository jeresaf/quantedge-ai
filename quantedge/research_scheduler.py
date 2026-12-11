"""Bounded synthetic research supervisor; no grant creation or retries."""
from collections import Counter
from contextlib import closing
from threading import Event
from .supervisor_lock import ownership
from .research_queue import Queue
from .research_worker import work_once
from .signed_budget import current

def run(queue, *, cycles=1, interval=5, stop=None):
    if type(queue) is not Queue:
        raise ValueError("synthetic queue required")
    if type(cycles) is not int or not 1 <= cycles <= 10000:
        raise ValueError("invalid cycle count")
    if type(interval) is not int or not 1 <= interval <= 300:
        raise ValueError("invalid polling interval")
    queue.require_operational()
    with ownership(queue.root):
        return _run_owned(queue, cycles, interval, stop)

def _run_owned(queue, cycles, interval, stop):
    stop = Event() if stop is None else stop
    with closing(queue.connect()) as db, db:
        queue._check(db)
        db.execute("""CREATE TABLE IF NOT EXISTS scheduler_cycle (
            id INTEGER PRIMARY KEY, started TEXT NOT NULL, ended TEXT,
            outcome TEXT NOT NULL CHECK(outcome IN ('RUNNING','IDLE','COMPLETE',
            'FAILED','INTERRUPTED','EXPIRED','ERROR')))""")
        # Exclusive local ownership proves previous supervisors have exited,
        # not that any orphan child has exited. Existing job leases still apply.
        db.execute("UPDATE scheduler_cycle SET ended=?, outcome='INTERRUPTED' WHERE outcome='RUNNING'", (current().isoformat(),))
    outcomes = Counter()
    for i in range(cycles):
        if stop.is_set():
            break
        with closing(queue.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            queue._check(db)
            if db.execute("SELECT count(*) FROM scheduler_cycle").fetchone()[0] >= 100000:
                raise RuntimeError("scheduler history capacity reached")
            cid = db.execute("INSERT INTO scheduler_cycle(started,outcome) VALUES (?, 'RUNNING')",
                             (current().isoformat(),)).lastrowid
        outcome = "ERROR"
        try:
            queue.recover()
            result = work_once(queue)
            value = "IDLE" if result is None else result["status"]
            if value not in ("IDLE","COMPLETE","FAILED","INTERRUPTED","EXPIRED"):
                raise RuntimeError("unexpected worker outcome")
            outcome = value
        finally:
            with closing(queue.connect()) as db, db:
                queue._check(db)
                db.execute("UPDATE scheduler_cycle SET ended=?, outcome=? WHERE id=? AND outcome='RUNNING'",
                           (current().isoformat(), outcome, cid))
        outcomes[outcome] += 1
        if i+1 < cycles and stop.wait(interval):
            break
    return {"cycles":sum(outcomes.values()),"outcomes":dict(outcomes),
            "production_admission":False,"promotion":"BLOCKED","real_orders":0}

def health(queue):
    if type(queue) is not Queue:
        raise ValueError("synthetic queue required")
    with closing(queue.connect()) as db, db:
        db.execute("BEGIN")
        queue._check(db)
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scheduler_cycle'").fetchone()
        rows = [] if not exists else db.execute("SELECT outcome,count(*) FROM scheduler_cycle GROUP BY outcome").fetchall()
        latest = None if not exists else db.execute("SELECT started,ended,outcome FROM scheduler_cycle ORDER BY id DESC LIMIT 1").fetchone()
    return {"counts":dict(rows),"latest":latest,"production_admission":False,
            "promotion":"BLOCKED"}
