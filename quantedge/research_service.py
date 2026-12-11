"""Bounded synthetic scheduler service; public trust anchors only."""
import argparse
import json
import os
from pathlib import Path
import signal
from threading import Event
from .research_queue import Queue
from .research_scheduler import run
from .signed_budget import Policy

def load_policy(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular policy file required")
    with path.open("rb") as stream:
        data = stream.read(4097)
    if len(data) > 4096:
        raise ValueError("policy too large")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate policy field")
            result[key] = value
        return result
    raw = json.loads(data, object_pairs_hook=unique)
    if type(raw) is not dict or set(raw) != {"owner_key","reviewer_key","evidence_sha256","ceiling"}:
        raise ValueError("public synthetic policy fields required")
    return Policy(**raw)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--cycles", type=int, default=10000)
    parser.add_argument("--interval", type=int, default=5)
    args = parser.parse_args(argv)
    os.umask(0o077)
    policy = load_policy(args.policy)
    stop = Event()
    def shutdown(signum, frame):
        stop.set()
    previous = {sig:signal.signal(sig,shutdown) for sig in (signal.SIGINT,signal.SIGTERM)}
    try:
        result = run(Queue(args.root,policy),cycles=args.cycles,interval=args.interval,stop=stop)
        print(json.dumps(result,sort_keys=True),flush=True)
    finally:
        for sig,handler in previous.items():
            signal.signal(sig,handler)

if __name__ == "__main__":
    main()
