"""Actual audit failure exercise for a disposable Linux OpenBao instance.

Both configured file sinks are private fixture files. Renaming them and using
/dev/full after SIGHUP injects a real ENOSPC write failure without filling a disk
or modifying host logs. Confirm opened file descriptors before making assertions.
"""
import json
import os
from pathlib import Path
import secrets
import signal
import stat
import time

from quantedge.phase20_register import require
from quantedge.phase21_identity import DATA, META
from deployment.phase21_openbao_fixture import call, LIMIT

def audit_events(path):
    require(path.is_file() and 0 < path.stat().st_size <= 16 * LIMIT,
            "bounded audit evidence required")
    return [json.loads(line) for line in path.read_bytes().splitlines()]

def fd_identity(path):
    s = path.stat()
    return s.st_dev, s.st_ino

def wait_for_fds(proc, paths):
    wanted = [fd_identity(Path(p)) for p in paths]
    for _ in range(100):
        require(proc.poll() is None, "audit fault server exited")
        available = []
        for f in Path("/proc", str(proc.pid), "fd").iterdir():
            try:
                available.append(fd_identity(f))
            except (FileNotFoundError, PermissionError):
                continue
        if all(available.count(target) >= wanted.count(target) for target in wanted):
            return
        time.sleep(.05)
    raise ValueError("audit sinks not reopened as requested")

def inject(path):
    saved = path.with_name(path.name + ".held")
    require(path.is_file() and not path.is_symlink() and not saved.exists(),
            "only disposable regular audit sink can be faulted")
    path.rename(saved)
    path.symlink_to("/dev/full")
    return saved

def restore(path, saved):
    require(path.is_symlink() and os.readlink(path) == "/dev/full",
            "unexpected fault target")
    path.unlink()
    saved.rename(path)

def paired(events, path, operation):
    ids = {}
    for e in events:
        req = e.get("request") or {}
        if req.get("path") == path and req.get("operation") == operation and req.get("id"):
            ids.setdefault(req["id"], set()).add(e["type"])
    return any({"request", "response"} <= types for types in ids.values())

def exercise(proc, primary, secondary, upstream, request, admin, admin_ctx, back_ids,
             tokens, private, initial_value, front_audit, rows):
    # Record initial health and pair checks before any fault. Existing fixture
    # has version 2 at entry; no failure-only mutation may create a version.
    require(stat.S_ISCHR(Path("/dev/full").stat().st_mode), "Linux fault device required")
    try:
        with open("/dev/full", "wb", buffering=0) as f:
            f.write(b"qe21-fault-probe")
    except OSError as exc:
        require(exc.errno == 28, "fault device must produce ENOSPC")
    else:
        raise ValueError("fault device did not fail")
    upstream("audit_secondary_enable", "PUT", "/sys/audit/qe-secondary", admin,
             {"type": "file", "options": {"file_path": str(secondary), "log_raw": "false", "mode": "0000"}})
    require(request("dual_audit_gateway_read", "gateway", "GET", "/" + DATA)
            == {"fixture": initial_value, "version": 2}, "dual audit read mismatch")
    require(request("dual_audit_auditor_metadata", "auditor", "GET", "/" + META)
            == {"version": 2}, "dual audit metadata mismatch")
    wait_for_fds(proc, [primary, secondary])
    for path in (primary, secondary):
        require(paired(audit_events(path), DATA, "read"), "missing dual-device read pair")
    # Broker audit store independently fails before forwarding to OpenBao.
    held_front = front_audit.with_name(front_audit.name + ".held")
    front_audit.rename(held_front)
    attempted = "fabricated-" + secrets.token_hex(24)
    private.append(attempted)
    sizes = (primary.stat().st_size, secondary.stat().st_size)
    try:
        for role, method, path, body in (
            ("gateway", "GET", "/" + DATA, None),
            ("auditor", "GET", "/" + META, None),
            ("custodian", "POST", "/" + DATA, {"cas": 2, "fixture": attempted}),
        ):
            require(request("broker_audit_missing_" + role, role, method, path, 503, body=body)
                    == {"error": "audit unavailable"}, "broker audit failure not sanitized")
        require(sizes == (primary.stat().st_size, secondary.stat().st_size),
                "broker forwarded request while intent audit unavailable")
    finally:
        held_front.rename(front_audit)
    require(request("broker_audit_restored_no_mutation", "gateway", "GET", "/" + DATA)
            == {"fixture": initial_value, "version": 2}, "broker outage changed state")
    v3 = "fabricated-" + secrets.token_hex(24)
    private.append(v3)
    one = inject(primary)
    try:
        proc.send_signal(signal.SIGHUP)
        wait_for_fds(proc, [Path("/dev/full"), secondary])
        before_primary, before_secondary = one.stat().st_size, secondary.stat().st_size
        require(request("single_sink_outage_gateway_read", "gateway", "GET", "/" + DATA)
                == {"fixture": initial_value, "version": 2}, "surviving audit read failed")
        require(request("single_sink_outage_custodian_rotate", "custodian", "POST", "/" + DATA,
                        body={"cas": 2, "fixture": v3}) == {"version": 3}, "surviving audit write failed")
        require(request("single_sink_outage_auditor_metadata", "auditor", "GET", "/" + META)
                == {"version": 3}, "surviving audit metadata failed")
        require(one.stat().st_size == before_primary and secondary.stat().st_size > before_secondary,
                "one-sink failure not observed on physical sinks")
        # Only newly appended secondary events qualify degraded-mode coverage.
        events = [json.loads(line) for line in secondary.read_bytes()[before_secondary:].splitlines()]
        for path, op in ((DATA, "read"), (DATA, "update"), (META, "read")):
            require(paired(events, path, op), "surviving audit request/response pair missing")
        two = inject(secondary)
        try:
            proc.send_signal(signal.SIGHUP)
            wait_for_fds(proc, [Path("/dev/full"), Path("/dev/full")])
            # Unauthenticated health is intentionally not an audit-gated route;
            # it proves the listener remains live rather than all traffic failing.
            health, _ = call(admin_ctx, "GET", "/sys/health")
            require(health == 200 and proc.poll() is None, "fault caused complete listener outage")
            rows.append({"case": "both_sinks_failed_listener_still_healthy", "http_status": health})
            for role, method, path, body in (
                ("gateway", "GET", "/" + DATA, None),
                ("auditor", "GET", "/" + META, None),
                ("custodian", "POST", "/" + DATA, {"cas": 3, "fixture": attempted}),
            ):
                result = request("both_sinks_failed_front_" + role, role, method, path, 503, body=body)
                require(result in ({"error": "upstream denied"}, {"error": "upstream unavailable"}),
                        "front disclosed upstream error details")
                payload = None if body is None else {"options": {"cas": body["cas"]},
                                                       "data": {"fixture": body["fixture"]}}
                status, obj = call(back_ids[role][0], method, path, tokens[role], payload)
                require(500 <= status <= 599 and "data" not in obj and "auth" not in obj,
                        "native audited request did not fail closed")
                require(all(x not in json.dumps(obj) for x in private), "private material in native error")
                rows.append({"case": "both_sinks_failed_native_" + role, "http_status": status})
            require(proc.poll() is None and call(admin_ctx, "GET", "/sys/health")[0] == 200,
                    "fault qualification lost live listener")
        finally:
            restore(secondary, two)
            proc.send_signal(signal.SIGHUP)
            wait_for_fds(proc, [Path("/dev/full"), secondary])
        # One healthy device restores availability while the primary still fails.
        require(request("secondary_recovered_no_outage_mutation", "gateway", "GET", "/" + DATA)
                == {"fixture": v3, "version": 3}, "failed audit writes altered secret")
        require(request("secondary_recovered_version", "auditor", "GET", "/" + META)
                == {"version": 3}, "failed audit writes altered version")
    finally:
        restore(primary, one)
        proc.send_signal(signal.SIGHUP)
        wait_for_fds(proc, [primary, secondary])
    require(request("dual_sinks_restored_read", "gateway", "GET", "/" + DATA)
            == {"fixture": v3, "version": 3}, "restored read mismatch")
    require(request("dual_sinks_restored_auditor", "auditor", "GET", "/" + META)
            == {"version": 3}, "restored metadata mismatch")
    return {"classification": "ISOLATED_ACTUAL_AUDIT_OUTAGE_ONLY",
            "broker_intent_audit_missing_denied_before_backend": True,
            "single_device_failure_redundancy": True,
            "both_file_devices_real_enospc": True,
            "both_devices_failed_front_and_native_denied": True,
            "unaudited_health_still_live": True,
            "failed_rotation_version_unchanged": True,
            "audit_recovery_without_disabling_audit": True,
            "surviving_device_request_response_pairs_verified": True,
            "blocking_sink_timeout": "NOT_TESTED",
            "response_only_audit_failure_commit_ambiguity": "NOT_TESTED",
            "production_audit_independence": "NOT_ESTABLISHED"}
