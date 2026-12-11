"""Observational activity status, not proof of worker liveness."""
from contextlib import closing
from datetime import timedelta
from .research_queue import Queue
from .signed_budget import current, clock, timestamp

def inspect(queue, *, at=None, stale_seconds=30):
    if type(queue) is not Queue:
        raise ValueError("synthetic queue required")
    if type(stale_seconds) is not int or not 1 <= stale_seconds <= 120:
        raise ValueError("invalid stale threshold")
    at = current() if at is None else clock(at)
    with closing(queue.connect()) as db, db:
        db.execute("BEGIN")
        queue._check(db)
        rows = db.execute("""SELECT c.job_id,c.started,c.deadline,w.started,a.last_seen,t.status
            FROM claim c LEFT JOIN worker_start w ON w.job_id=c.job_id
            LEFT JOIN worker_activity a ON a.job_id=c.job_id
            LEFT JOIN terminal t ON t.job_id=c.job_id ORDER BY c.job_id""").fetchall()
    jobs = []
    for jid, claimed, deadline, started, seen, terminal in rows:
        if terminal:
            status = terminal
        elif at < timestamp(claimed) or (started and at < timestamp(started)) or (seen and at < timestamp(seen)):
            status = "CLOCK_REGRESSION"
        elif at >= timestamp(deadline):
            status = "LEASE_EXPIRED"
        elif not started:
            status = "AWAITING_START"
        elif not seen:
            status = "ACTIVITY_UNKNOWN"
        elif at - timestamp(seen) >= timedelta(seconds=stale_seconds):
            status = "STALE_ACTIVITY"
        else:
            status = "RECENT_ACTIVITY"
        jobs.append({"job_id":jid,"deadline":deadline,"worker_started":started,
                     "last_seen":seen,"status":status})
    return {"jobs":jobs,"observational_only":True,"production_admission":False,
            "promotion":"BLOCKED","real_orders":0}
