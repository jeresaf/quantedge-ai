"""Parent-side watchdog for the fixed local worker process group."""
from contextlib import closing
import os
import signal
import subprocess
import time
from .signed_budget import current, timestamp
from .worker_health import inspect

POLL_SECONDS = 2
START_GRACE = 20
STALE_SECONDS = 30

def check(queue, job, elapsed):
    if current() >= timestamp(job["deadline"]):
        raise TimeoutError("worker lease expired")
    rows = [r for r in inspect(queue, stale_seconds=STALE_SECONDS)["jobs"]
            if r["job_id"] == job["job_id"]]
    if len(rows) != 1:
        raise PermissionError("worker claim missing")
    status = rows[0]["status"]
    if status == "RECENT_ACTIVITY":
        return
    if status == "AWAITING_START" and elapsed < START_GRACE:
        return
    raise PermissionError("worker watchdog: "+status)

def communicate(process, request, queue, job, timeout):
    started = time.monotonic()
    deadline = started + timeout
    payload = request
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("worker wall timeout")
            try:
                process.communicate(payload, timeout=min(POLL_SECONDS, remaining))
                return
            except subprocess.TimeoutExpired:
                # Popen retains its pending input; never send the request twice.
                payload = None
                check(queue, job, time.monotonic()-started)
    except BaseException:
        # launch() creates a separate session. Kill before the caller's
        # Popen context manager can wait indefinitely on a failed watchdog.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()
        raise
