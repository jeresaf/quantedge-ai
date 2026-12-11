"""Periodic claim activity inside the fixed worker, not remote attestation."""
from contextlib import contextmanager
import os
from threading import Event, Thread

INTERVAL = 5

@contextmanager
def periodic(queue, jid, token):
    stop = Event()
    def beat():
        while not stop.wait(INTERVAL):
            try:
                queue.heartbeat(jid, token)
            except Exception:
                # Only used inside the dedicated worker subprocess. Do not
                # publish a successful exit after losing activity authority.
                os._exit(74)
    thread = Thread(target=beat, name="claim-heartbeat", daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        # SQLite busy timeout is 15 seconds; parent wall limit still applies.
        thread.join(timeout=16)
        if thread.is_alive():
            os._exit(74)
