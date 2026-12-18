"""Disposable C4 independently keyed audit RPC and forward reconciliation.

No provider or production data; AF_UNIX in distinct-UID mode, isolated
loopback TCP in same-UID mode. Only the distinct-UID mode verifies peers.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import struct
import sys

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment.phase21b_renewal import atomic

MAX = 2 * o.MAX_BYTES + 65536
ROLES = (*o.NAMES, "producer", "reader", "intruder")
UIDS = dict(zip(ROLES, range(11201, 11207)))
ERRORS = (ValueError, OSError, RuntimeError, KeyError, TypeError, TimeoutError, o.subprocess.SubprocessError)
require = b.require


def validator(rotation):
    if rotation:
        from deployment.phase21c5_events import validate
        return validate
    return o.validate_event


def ids(distinct):
    return UIDS if distinct else dict.fromkeys(ROLES, os.geteuid())


def receive(sock):
    raw = bytearray()
    while True:
        chunk = sock.recv(min(65536, MAX + 1 - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
        require(len(raw) <= MAX, "audit RPC exceeds bound")
    require(raw.endswith(b"\n"), "incomplete audit RPC")
    return o.json_strict(bytes(raw))


def wire(sock, obj):
    raw = b.encoded(obj)
    require(len(raw) <= MAX, "audit RPC exceeds bound")
    sock.sendall(raw)
    sock.shutdown(socket.SHUT_WR)


def rpc(root, name, req, distinct):
    with socket.socket(socket.AF_UNIX if distinct else socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        endpoint = root / ("rpc-" + name) / "s"
        if distinct:
            sock.connect(str(endpoint))
            _, uid, gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            require(uid == ids(distinct)[name] and gid == uid, "wrong audit peer")
        else:
            # Explicit same-UID loopback fixture, no kernel peer authentication.
            port = int(o.regular(endpoint, 32))
            require(0 < port < 65536, "invalid fixture port")
            sock.connect(("127.0.0.1", port))
        wire(sock, req)
        response = receive(sock)
    require(type(response) is dict and set(response) == {"ok", "result"} and response["ok"] is True,
            "audit RPC denied or unavailable")
    return response["result"]


def trust(root):
    raw = o.regular(root / "trust" / "pins.json", 4096)
    pins = o.json_strict(raw)
    require(type(pins) is dict and set(pins) == set(o.NAMES) and
            len(set(pins.values())) == 3 and all(o.hexval(v) for v in pins.values()), "invalid trust")
    for role, pin in pins.items():
        require(b.sha(o.regular(root / "trust" / (role + ".pem"), 4096)) == pin, "public key mismatch")
    return raw, pins


def checked_logs(root, logs, rotation=False):
    require(type(logs) is dict and set(logs) == set(o.SINKS), "invalid audit log inventory")
    for name, rows in logs.items():
        require(type(rows) is list and len(rows) <= o.MAX_RECORDS, "record inventory")
        prev = o.ZERO
        seen = set()
        for k, row in enumerate(rows, 1):
            body = o.verify_signed(root / "trust" / (name + ".pem"), row,
                                   ("sink", "sequence", "previous", "event"))
            require(body["sink"] == name and type(body["sequence"]) is int and
                    body["sequence"] == k and body["previous"] == prev, "chain mismatch")
            e = validator(rotation)(body["event"])
            require(e["event_id"] not in seen, "duplicate event")
            seen.add(e["event_id"])
            prev = row["sha256"]
    return logs


def verify_checkpoint(root, cp, logs, exact=True):
    body = o.verify_signed(root / "trust" / "witness.pem", cp,
                           ("count", "heads", "events_sha256", "previous"))
    k = body["count"]
    require(type(k) is int and 0 <= k <= o.MAX_RECORDS and
            type(body["heads"]) is dict and set(body["heads"]) == set(o.SINKS) and
            all(o.hexval(x) for x in (*body["heads"].values(), body["events_sha256"], body["previous"])),
            "checkpoint shape")
    for name, rows in logs.items():
        require(len(rows) >= k and (not exact or len(rows) == k), "checkpoint length mismatch")
        require(o.head(rows[:k]) == body["heads"][name] and
                o.event_digest(rows[:k]) == body["events_sha256"], "checkpoint prefix mismatch")
    return cp


def checkpoint(private, logs, previous):
    a, z = (logs[n] for n in o.SINKS)
    require(o.events(a) == o.events(z), "divergent audit sinks")
    cp = o.signed(private, {"count": len(a), "heads": {n: o.head(logs[n]) for n in o.SINKS},
                            "events_sha256": o.event_digest(a), "previous": previous})
    atomic(private / "checkpoint.json", b.encoded(cp))
    return cp


def initialize(root, name):
    p = o.private(root / name)
    o.keypair(p)
    if name in o.SINKS:
        (p / "events.jsonl").touch(mode=0o600, exist_ok=False)
        (p / "lock").touch(mode=0o600, exist_ok=False)
    else:
        checkpoint(p, {n: [] for n in o.SINKS}, o.ZERO)


def dispatch(root, name, peer, req, distinct, rotation=False):
    _, pins = trust(root)
    private = o.private(root / name)
    require(type(req) is dict, "RPC object required")
    operation = req.get("op")
    identities = ids(distinct)
    producer = peer == identities["producer"]
    reader = peer == identities["reader"]
    require(producer or reader, "unauthorized audit peer")
    if operation == "read":
        require(set(req) == {"op"}, "read schema")
        if name in o.SINKS:
            return o.load_log(private, name, pins[name], validator(rotation))
        cp = o.json_strict(o.regular(private / "checkpoint.json", 4096))
        o.verify_signed(root / "trust" / "witness.pem", cp, ("count", "heads", "events_sha256", "previous"))
        return cp
    require(producer, "write not authorized")
    if operation == "append" and name in o.SINKS:
        require(set(req) == {"op", "event"}, "append schema")
        return o.sink_append(private, name, pins[name], validator(rotation)(req["event"]), event_check=validator(rotation))
    if operation == "advance" and name == "witness":
        require(set(req) == {"op", "logs", "prior", "event"} and o.hexval(req["prior"]), "advance schema")
        e = validator(rotation)(req["event"])
        logs = checked_logs(root, req["logs"], rotation)
        if rotation:
            from deployment.phase21c5_events import history
            for rows in logs.values():
                history(o.events(rows))
            require(o.events(logs[o.SINKS[0]]) == o.events(logs[o.SINKS[1]]), "rotation history divergence")
        cp = o.json_strict(o.regular(private / "checkpoint.json", 4096))
        verify_checkpoint(root, cp, logs, exact=False)
        k = cp["count"]
        if cp["sha256"] != req["prior"]:
            require(cp["previous"] == req["prior"] and k > 0 and all(
                len(rows) == k and rows[-1]["event"] == e for rows in logs.values()), "unexpected witness advancement")
            return cp
        require(all(len(rows) == k + 1 and rows[-1]["event"] == e for rows in logs.values()),
                "only one expected event may advance")
        return checkpoint(private, logs, cp["sha256"])
    raise ValueError("unsupported audit operation")


def serve(root, name, distinct, rotation=False):
    require(os.geteuid() == ids(distinct)[name], "service UID")
    if distinct:
        from deployment.phase21_process_isolation import identity
        identity(os.getpid(), UIDS[name])
    trust(root)
    path = root / ("rpc-" + name) / "s"
    require(not path.exists(), "socket already exists")
    with socket.socket(socket.AF_UNIX if distinct else socket.AF_INET, socket.SOCK_STREAM) as listener:
        if distinct:
            listener.bind(str(path))
            path.chmod(0o666)
        else:
            listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        if not distinct:
            atomic(path, (str(listener.getsockname()[1]) + "\n").encode())
        while True:
            sock, _ = listener.accept()
            with sock:
                sock.settimeout(3)
                try:
                    uid = os.geteuid()
                    if distinct:
                        _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    require(uid in (ids(distinct)["producer"], ids(distinct)["reader"]), "unauthorized peer")
                    result = dispatch(root, name, uid, receive(sock), distinct, rotation)
                    response = {"ok": True, "result": result}
                except ERRORS:
                    response = {"ok": False, "result": None}
                try:
                    wire(sock, response)
                except OSError:
                    pass  # caller may have timed out; durable record is reconciled on next attempt


def snapshot(root, distinct, rotation=False):
    trust(root)
    logs = checked_logs(root, {n: rpc(root, n, {"op": "read"}, distinct) for n in o.SINKS}, rotation)
    cp = rpc(root, "witness", {"op": "read"}, distinct)
    return logs, cp


class Producer:
    """One serialized producer; audit gate never treats a pending operation as admitted."""
    def __init__(self, root, distinct, rotation=False):
        self.root = root
        self.distinct = distinct
        self.rotation = rotation
        self.dir = o.private(root / "producer")
        self.journal = self.dir / "journal.json"

    def state(self):
        j = o.json_strict(o.regular(self.journal, 4096))
        require(type(j) is dict and set(j) == {"pin", "pending"} and o.hexval(j["pin"]), "journal schema")
        if j["pending"] is not None:
            validator(self.rotation)(j["pending"])
        return j

    def save(self, pin, pending):
        atomic(self.journal, b.encoded({"pin": pin, "pending": pending}))

    def init(self, genesis_pin):
        require(not self.journal.exists() and o.hexval(genesis_pin), "initial journal pin")
        logs, cp = snapshot(self.root, self.distinct, self.rotation)
        verify_checkpoint(self.root, cp, logs)
        require(cp["count"] == 0 and cp["previous"] == o.ZERO and cp["sha256"] == genesis_pin, "genesis mismatch")
        self.save(genesis_pin, None)

    def healthy(self):
        j = self.state()
        require(j["pending"] is None, "pending audit decision")
        logs, cp = snapshot(self.root, self.distinct, self.rotation)
        verify_checkpoint(self.root, cp, logs)
        require(cp["sha256"] == j["pin"], "pinned checkpoint mismatch")
        return cp

    def publish(self, e, crash="none"):
        with o.locked(self.dir / "lock"):
            cp = self.healthy()
            validator(self.rotation)(e)
            require(e["attempt"] == cp["count"] + 1, "event sequence regression")
            self.save(cp["sha256"], e)
            self._recover(crash)

    def recover(self, crash="none"):
        with o.locked(self.dir / "lock"):
            self._recover(crash)

    def _recover(self, crash):
        j = self.state()
        e = j["pending"]
        require(e is not None, "no pending operation")
        logs, cp = snapshot(self.root, self.distinct, self.rotation)
        verify_checkpoint(self.root, cp, logs, exact=False)
        k = cp["count"]
        if cp["sha256"] == j["pin"]:
            require(e["attempt"] == k + 1, "pending sequence mismatch")
            for n, rows in logs.items():
                require(len(rows) in (k, k + 1) and (len(rows) == k or rows[-1]["event"] == e),
                        "unrecognized tail")
                if len(rows) == k:
                    rpc(self.root, n, {"op": "append", "event": e}, self.distinct)
                if n == o.SINKS[0] and crash == "after-first":
                    os._exit(97)
            logs, cp = snapshot(self.root, self.distinct, self.rotation)
        else:
            require(cp["previous"] == j["pin"] and e["attempt"] == k, "unexpected witness transition")
        cp = rpc(self.root, "witness", {"op": "advance", "prior": j["pin"], "logs": logs, "event": e}, self.distinct)
        verify_checkpoint(self.root, cp, logs)
        require(cp["previous"] == j["pin"] and cp["count"] == e["attempt"], "unexpected commit")
        if crash == "after-witness":
            os._exit(97)
        self.save(cp["sha256"], None)


def export(root, destination, pin, distinct, rotation=False):
    """Reader-only public export; never export private keys or raw credentials."""
    raw, _ = trust(root)
    logs, cp = snapshot(root, distinct, rotation)
    verify_checkpoint(root, cp, logs)
    require(cp["sha256"] == pin, "external checkpoint pin mismatch")
    destination.mkdir(mode=0o700)
    for n in o.NAMES:
        d = destination / n
        d.mkdir(mode=0o700)
        b.write_new(d / "public.pem", o.regular(root / "trust" / (n + ".pem"), 4096))
        if n in o.SINKS:
            b.write_new(d / "events.jsonl", b"".join(b.encoded(row) for row in logs[n]))
        else:
            b.write_new(d / "checkpoint.json", b.encoded(cp))
    b.write_new(destination / "trust.json", raw)
    b.write_new(destination / "pinned-checkpoint.json", b.encoded({"sha256": pin}))
    return o.verify_export(destination, b.sha(raw), pin, validator(rotation))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("action", choices=("init-key", "serve", "rpc", "init-producer", "publish", "recover", "health", "export", "verify", "probe"))
    p.add_argument("--distinct", action="store_true")
    p.add_argument("--rotation", action="store_true")
    p.add_argument("--name")
    p.add_argument("--request")
    p.add_argument("--pin")
    p.add_argument("--trust-pin")
    p.add_argument("--dest", type=Path)
    p.add_argument("--crash", choices=("none", "after-first", "after-witness"), default="none")
    args = p.parse_args()
    try:
        root = args.root
        if args.action == "init-key":
            initialize(root, args.name)
            return
        if args.action == "serve":
            serve(root, args.name, args.distinct, args.rotation)
            return
        if args.action == "rpc":
            result = rpc(root, args.name, json.loads(args.request), args.distinct)
        elif args.action == "verify":
            result = o.verify_export(args.dest, args.trust_pin, args.pin, validator(args.rotation))
        elif args.action == "export":
            result = export(root, args.dest, args.pin, args.distinct, args.rotation)
        elif args.action == "probe":
            from deployment.phase21_process_isolation import deny_file, deny_directory, deny_proc
            spec = json.loads(args.request)
            for f in spec["files"]:
                deny_file(f)
                deny_file(f, writing=True)
            for d in spec["dirs"]:
                deny_directory(d)
            for pid in spec["pids"]:
                deny_proc(pid)
            result = {"denied": True}
        else:
            producer = Producer(root, args.distinct, args.rotation)
            if args.action == "init-producer":
                producer.init(args.pin)
            elif args.action == "publish":
                producer.publish(json.loads(args.request), args.crash)
            elif args.action == "recover":
                producer.recover(args.crash)
            elif args.action == "health":
                with o.locked(producer.dir / "lock", shared=True):
                    result = producer.healthy()
                print(b.canonical(result).decode())
                return
            result = producer.state()
        print(b.canonical(result).decode())
    except ERRORS:
        print("audit operation denied", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
