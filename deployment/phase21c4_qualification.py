"""Run disposable C4 socket/storage tests; only privileged hosted runs prove UID isolation."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import zipfile

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c4_audit as a
from deployment import phase21c4_transfer as transfer

MODULE = "deployment.phase21c4_audit"
TRANSFER = "deployment.phase21c4_transfer"
BASE_CASES = (
    "three_distinct_signing_keys", "genesis_pinned", "initial_publish", "reader_public_snapshot",
    "sink_stopped_admission_denied", "sink_restart_same_checkpoint", "sink_timeout_admission_denied",
    "timeout_recovered_same_checkpoint", "producer_abrupt_exit_after_first_sink", "partial_tail_admission_denied",
    "partial_tail_recovery_exact_once", "producer_abrupt_exit_after_witness", "witness_pending_admission_denied",
    "witness_recovery_exact_once", "witness_stopped_admission_denied", "witness_restart_same_checkpoint",
    "stale_event_replay_denied", "unexpected_sink_tail_denied", "signed_tail_truncation_denied",
    "restored_exact_chain_admitted", "tampered_record_denied", "restored_signature_admitted",
    "public_transfer_recipient_verified", "duplicate_destination_denied", "old_valid_archive_replay_denied",
    "archive_byte_tamper_denied", "wrong_trust_pin_denied", "unlisted_archive_entry_denied",
)
UID_CASES = ("distinct_service_identity", "producer_private_storage_denied", "reader_private_storage_denied",
             "sink_cross_storage_denied", "intruder_rpc_denied", "reader_append_denied", "reader_witness_advance_denied")
require = b.require
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "PYTHONDONTWRITEBYTECODE": "1", "OPENSSL_CONF": "/dev/null"}
SOURCE_PATHS = ("deployment/phase21b_boundary.py", "deployment/phase21b_renewal.py",
                "deployment/phase21b_operations.py", "deployment/phase21_process_isolation.py", "deployment/phase21c4_audit.py",
                "deployment/phase21c4_transfer.py", "deployment/phase21c4_qualification.py")


def source_hashes():
    base = Path(__file__).resolve().parents[1]
    return {n: b.sha((base / n).read_bytes()) for n in SOURCE_PATHS}


def isolated():
    require({l.split(":", 1)[0].strip() for l in Path("/proc/net/dev").read_text().splitlines()[2:]} == {"lo"},
            "loopback-only namespace required")
    require(not any(l.split()[1] == "00000000" for l in Path("/proc/net/route").read_text().splitlines()[1:] if l.split()), "default route forbidden")


class Fixture:
    def __init__(self, root, distinct, rotation=False):
        self.root, self.distinct = root, distinct
        self.rotation = rotation
        self.processes = {}
        self.uids = a.ids(distinct)
        self.source = Path(__file__).resolve().parents[1]
        if distinct:
            require(os.geteuid() == 0 and os.getpid() != 1 and os.getppid() == 1,
                    "distinct UID fixture requires private PID namespace root child")
            import pwd, grp
            for uid in a.UIDS.values():
                for lookup in (pwd.getpwuid, grp.getgrgid):
                    try:
                        lookup(uid)
                    except KeyError:
                        continue
                    raise ValueError("fixture principal already assigned")
            from deployment.phase21_process_isolation import copy_source, proc_status
            for p in Path("/proc").iterdir():
                if p.name.isdigit():
                    try:
                        s = proc_status(int(p.name))
                    except FileNotFoundError:
                        continue
                    require(not set(a.UIDS.values()).intersection(map(int, s["Uid"].split() + s["Gid"].split())),
                            "fixture principal already active")
            root.chmod(0o755)
            self.source = copy_source(root)
        for role in a.ROLES:
            self.directory(role, role)
        for name in o.NAMES:
            self.directory("rpc-" + name, name, 0o755)
            self.run(name, "init-key", "--name", name)
        (root / "producer" / "lock").touch(mode=0o600)
        if distinct:
            os.chown(root / "producer" / "lock", self.uids["producer"], self.uids["producer"])
        p = root / "trust"
        p.mkdir(mode=0o755)
        pins = {}
        for n in o.NAMES:
            raw = (root / n / "public.pem").read_bytes()
            pins[n] = b.sha(raw)
            (p / (n + ".pem")).write_bytes(raw)
            (p / (n + ".pem")).chmod(0o444)
        (p / "pins.json").write_bytes(b.encoded(pins))
        (p / "pins.json").chmod(0o444)
        p.chmod(0o555)

    def directory(self, name, role, mode=0o700):
        p = self.root / name
        p.mkdir(mode=mode)
        p.chmod(mode)
        if self.distinct:
            os.chown(p, self.uids[role], self.uids[role])
        return p

    def command(self, role, module, args):
        cmd = [sys.executable, "-B", "-m", module, *map(str, args)]
        if self.distinct:
            uid = self.uids[role]
            cmd = ["/usr/bin/setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
                   "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", "--no-new-privs", "--", *cmd]
        env = dict(ENV, PYTHONPATH=str(self.source), HOME=str(self.root / role))
        return cmd, env

    def args(self, action, args):
        return [self.root, action, *(["--distinct"] if self.distinct else []), *(["--rotation"] if self.rotation else []), *args]

    def execute(self, role, module, args, expected=0):
        cmd, env = self.command(role, module, args)
        r = subprocess.run(cmd, env=env, cwd=self.source, umask=0o077, capture_output=True, timeout=30)
        require(r.returncode == expected, "unexpected exit: " + role + " " + str(args[1]) + " " + str(r.returncode) + " " + r.stderr.decode()[:300])
        return json.loads(r.stdout) if expected == 0 and r.stdout else None

    def run(self, role, action, *args, expected=0):
        return self.execute(role, MODULE, self.args(action, args), expected)

    def start(self, name):
        path = self.root / ("rpc-" + name) / "s"
        require(name not in self.processes, "already running")
        if path.is_socket() or (not self.distinct and path.is_file()):
            path.unlink()
        cmd, env = self.command(name, MODULE, self.args("serve", ("--name", name)))
        p = subprocess.Popen(cmd, env=env, cwd=self.source, umask=0o077, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.processes[name] = p
        for _ in range(150):
            require(p.poll() is None, "audit service exited" + (p.stderr.read().decode() if p.poll() is not None else ""))
            if (path.is_socket() if self.distinct else path.is_file()):
                return
            time.sleep(.02)
        raise ValueError("audit service startup timeout")

    def stop(self, name):
        p = self.processes.pop(name)
        p.kill()
        require(p.wait(timeout=5) == -signal.SIGKILL, "audit service not actually killed")

    def close(self):
        for name in list(self.processes):
            p = self.processes.pop(name)
            if p.poll() is None:
                p.kill()
            p.communicate(timeout=5)

    def health(self, expected=0):
        return self.run("producer", "health", expected=expected)

    def publish(self, e, crash="none", expected=0):
        return self.run("producer", "publish", "--request", b.canonical(e).decode(), "--crash", crash, expected=expected)

    def checkpoint(self):
        return self.run("reader", "rpc", "--name", "witness", "--request", '{"op":"read"}')

    def pack(self, name, pin, trust_pin):
        destination = self.root / "reader" / name
        self.run("reader", "export", "--dest", destination, "--pin", pin)
        archive = self.root / "reader" / (name + ".zip")
        report = self.execute("reader", TRANSFER, ("pack", archive, destination, "--trust-pin", trust_pin, "--checkpoint-pin", pin, *(["--rotation"] if self.rotation else [])))
        return archive, report["archive_sha256"]

    def transfer_copy(self, source, name):
        dest = self.root / "intruder" / name
        shutil.copyfile(source, dest)
        dest.chmod(0o600)
        if self.distinct:
            os.chown(dest, self.uids["intruder"], self.uids["intruder"])
        return dest

    def receive(self, archive, name, cp, tp, archive_pin, expected=0):
        dest = self.root / "intruder" / name
        result = self.execute("intruder", TRANSFER, ("receive", archive, dest, "--trust-pin", tp,
                              "--checkpoint-pin", cp, "--archive-pin", archive_pin, *(["--rotation"] if self.rotation else [])), expected)
        if expected:
            require(not dest.exists() or name == "restored", "failed transfer published destination")
        return result


def qualify(commit, distinct, archive_output):
    b.candidate(commit)
    isolated()
    cases = []
    def check(name, ok=True):
        require(ok, "case failed: " + name)
        cases.append(name)
    def event(k):
        return o.event(k, "HEARTBEAT", o.CONFIGS["baseline"], 1700000000 + k)
    with tempfile.TemporaryDirectory(prefix="qe21c4-", dir="/tmp") as tmp:
        root = Path(tmp)
        f = Fixture(root, distinct)
        try:
            for n in o.NAMES:
                f.start(n)
            if distinct:
                from deployment.phase21_process_isolation import identity
                for n in o.NAMES:
                    identity(f.processes[n].pid, f.uids[n])
                check("distinct_service_identity")
                for role, names, case in (
                    ("producer", o.NAMES, "producer_private_storage_denied"),
                    ("reader", o.NAMES, "reader_private_storage_denied"),
                    ("sink-a", ("sink-b", "witness"), "sink_cross_storage_denied")):
                    spec = {"files": [str(root/n/"key.pem") for n in names] +
                            [str(root/n/("events.jsonl" if n in o.SINKS else "checkpoint.json")) for n in names],
                            "dirs": [str(root/n) for n in names], "pids": [f.processes[n].pid for n in names]}
                    check(case, f.run(role, "probe", "--request", b.canonical(spec).decode()) == {"denied": True})
                f.run("intruder", "rpc", "--name", "sink-a", "--request", '{"op":"read"}', expected=1)
                check("intruder_rpc_denied")
                f.run("reader", "rpc", "--name", "sink-a", "--request", b.canonical({"op":"append","event":event(1)}).decode(), expected=1)
                check("reader_append_denied")
            raw, pins = a.trust(root)
            tp = b.sha(raw)
            check("three_distinct_signing_keys", len(set(pins.values())) == 3)
            cp = f.checkpoint()
            f.run("producer", "init-producer", "--pin", cp["sha256"])
            check("genesis_pinned", f.health() == cp and cp["count"] == 0)
            f.publish(event(1))
            cp1 = f.health()
            check("initial_publish", cp1["count"] == 1)
            check("reader_public_snapshot", f.checkpoint() == cp1)
            if distinct:
                logs = {n: f.run("reader", "rpc", "--name", n, "--request", '{"op":"read"}') for n in o.SINKS}
                req = b.canonical({"op":"advance","prior":cp["sha256"],"logs":logs,"event":event(1)}).decode()
                # The exact idempotent advancement is valid for producer but not reader.
                f.run("reader", "rpc", "--name", "witness", "--request", req, expected=1)
                check("reader_witness_advance_denied", f.run("producer", "rpc", "--name", "witness", "--request", req) == cp1)
            old, old_pin = f.pack("old", cp1["sha256"], tp)
            f.stop("sink-b")
            f.health(expected=1)
            check("sink_stopped_admission_denied")
            f.start("sink-b")
            check("sink_restart_same_checkpoint", f.health() == cp1)
            stopped = f.processes["sink-b"]
            stopped.send_signal(signal.SIGSTOP)
            try:
                f.health(expected=1)
                check("sink_timeout_admission_denied", stopped.poll() is None)
            finally:
                stopped.send_signal(signal.SIGCONT)
            check("timeout_recovered_same_checkpoint", f.health() == cp1)
            f.publish(event(2), "after-first", 97)
            check("producer_abrupt_exit_after_first_sink")
            f.health(expected=1)
            check("partial_tail_admission_denied")
            f.run("producer", "recover")
            cp2 = f.health()
            check("partial_tail_recovery_exact_once", cp2["count"] == 2 and cp2["previous"] == cp1["sha256"])
            f.publish(event(3), "after-witness", 97)
            cp3 = f.checkpoint()
            check("producer_abrupt_exit_after_witness", cp3["count"] == 3)
            f.health(expected=1)
            check("witness_pending_admission_denied")
            f.run("producer", "recover")
            check("witness_recovery_exact_once", f.health() == cp3 and cp3["previous"] == cp2["sha256"])
            f.stop("witness")
            f.health(expected=1)
            check("witness_stopped_admission_denied")
            f.start("witness")
            check("witness_restart_same_checkpoint", f.health() == cp3)
            f.publish(event(1), expected=1)
            check("stale_event_replay_denied", f.health() == cp3)
            # A trusted producer can submit a raw append; it cannot advance the
            # independent witness without both chains and the pending pin.
            path = root / "sink-a" / "events.jsonl"
            correct = path.read_bytes()
            f.run("producer", "rpc", "--name", "sink-a", "--request", b.canonical({"op":"append","event":event(4)}).decode())
            f.health(expected=1)
            check("unexpected_sink_tail_denied")
            # Trusted disposable supervisor restores fixture bytes only.
            path.write_bytes(correct.splitlines(keepends=True)[0])
            f.health(expected=1)
            check("signed_tail_truncation_denied")
            path.write_bytes(correct)
            check("restored_exact_chain_admitted", f.health() == cp3)
            path.write_bytes(correct.replace(b'"phase":"HEARTBEAT"', b'"phase":"COMMIT"', 1))
            f.health(expected=1)
            check("tampered_record_denied")
            path.write_bytes(correct)
            check("restored_signature_admitted", f.health() == cp3)
            current, current_pin = f.pack("current", cp3["sha256"], tp)
            received = f.transfer_copy(current, "current.zip")
            pin = cp3["sha256"]
            r = f.receive(received, "restored", pin, tp, current_pin)
            check("public_transfer_recipient_verified", r["signed_records"] == 6 and r["checkpoint_sha256"] == pin)
            f.receive(received, "restored", pin, tp, current_pin, 1)
            check("duplicate_destination_denied")
            old_received = f.transfer_copy(old, "old.zip")
            f.receive(old_received, "old-replay", pin, tp, old_pin, 1)
            check("old_valid_archive_replay_denied")
            bad = f.transfer_copy(current, "bad.zip")
            bad.write_bytes(bad.read_bytes() + b"x")
            f.receive(bad, "bad", pin, tp, current_pin, 1)
            check("archive_byte_tamper_denied")
            f.receive(received, "wrong-trust", pin, o.ZERO, current_pin, 1)
            check("wrong_trust_pin_denied")
            extra = f.transfer_copy(current, "extra.zip")
            with zipfile.ZipFile(extra, "a") as z:
                z.writestr("../escape", b"fixture")
            f.receive(extra, "extra", pin, tp, b.sha(extra.read_bytes()), 1)
            check("unlisted_archive_entry_denied", not (root/"intruder"/"escape").exists())
            require(all(p.poll() is None for p in f.processes.values()), "service unexpectedly exited")
            archive_raw = o.regular(current, transfer.LIMIT)
            require(b.sha(archive_raw) == current_pin, "retained public archive mismatch")
            with archive_output.open("xb") as out:
                out.write(archive_raw)
                out.flush()
                os.fsync(out.fileno())
        finally:
            f.close()
    expected = list((UID_CASES if distinct else ()) + BASE_CASES)
    require(len(cases) == len(expected) and set(cases) == set(expected), "qualification case inventory")
    cases = expected
    return b.seal({"classification": "PHASE21C4_DISTINCT_UID_AUDIT_FIXTURE_ONLY" if distinct else "PHASE21C4_SAME_UID_AUDIT_FIXTURE_ONLY",
                   "candidate_commit": commit, "cases": cases, "case_count": len(cases), "source_sha256": source_hashes(),
                   "distinct_uid": distinct, "actual_unix_socket_services": 3 if distinct else 0, "actual_loopback_tcp_services": 0 if distinct else 3, "actual_terminated_services": 2,
                   "actual_process_abrupt_exits": 2, "actual_stopped_process_timeout": True,
                   "signed_records_transferred": 6, "public_transfer_archive_pin": current_pin,
                   "checkpoint_pin": pin, "trust_pin": tp, "recipient_same_physical_host": True,
                   "independent_admin_or_hardware_custody": False, "actual_cross_host_transfer": False,
                   "actual_c1_c2_vm_acceptance": False, "production_audit_integration": False,
                   "independent_execution_attestation": False, **b.AUTHORITY})


def verify(report, commit, report_pin, distinct, archive):
    b.candidate(commit)
    require(o.hexval(report_pin) and b.sha(b.encoded(report)) == report_pin, "report external pin mismatch")
    for key in ("public_transfer_archive_pin", "checkpoint_pin", "trust_pin"):
        require(o.hexval(report[key]) and report[key] != o.ZERO, "invalid public pin")
    cases = list((UID_CASES if distinct else ()) + BASE_CASES)
    expected = b.seal({"classification": "PHASE21C4_DISTINCT_UID_AUDIT_FIXTURE_ONLY" if distinct else "PHASE21C4_SAME_UID_AUDIT_FIXTURE_ONLY",
                      "candidate_commit": commit, "cases": cases, "case_count": len(cases), "source_sha256": source_hashes(),
                      "distinct_uid": distinct, "actual_unix_socket_services": 3 if distinct else 0, "actual_loopback_tcp_services": 0 if distinct else 3, "actual_terminated_services": 2,
                      "actual_process_abrupt_exits": 2, "actual_stopped_process_timeout": True,
                      "signed_records_transferred": 6, **{key: report[key] for key in ("public_transfer_archive_pin", "checkpoint_pin", "trust_pin")},
                      "recipient_same_physical_host": True, "independent_admin_or_hardware_custody": False,
                      "actual_cross_host_transfer": False, "actual_c1_c2_vm_acceptance": False, "production_audit_integration": False,
                      "independent_execution_attestation": False, **b.AUTHORITY})
    require(b.canonical(report) == b.canonical(expected), "report scope, cases or seal mismatch")
    with tempfile.TemporaryDirectory(prefix="qe21c4-verify-") as tmp:
        result = transfer.receive(archive, Path(tmp) / "verified", report["public_transfer_archive_pin"],
                                  report["trust_pin"], report["checkpoint_pin"])
        require(result["signed_records"] == 6 and result["events"] == 3, "public archive evidence mismatch")
    return b.seal({"classification":"PHASE21C4_PINNED_FIXTURE_REPORT_AND_PUBLIC_ARCHIVE_VERIFIED_ONLY", "candidate_commit":commit,
                   "report_pin":report_pin, "distinct_uid":distinct, "cases":len(cases), **b.AUTHORITY})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("qualify", "verify"))
    p.add_argument("--commit", required=True)
    p.add_argument("--distinct", action="store_true")
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--report", type=Path)
    p.add_argument("--report-pin")
    args = p.parse_args()
    if args.action == "qualify":
        if not args.distinct:
            b.new_loopback_namespace()
        require(not args.output.exists() and not args.archive.exists(), "fresh outputs required")
        report = qualify(args.commit, args.distinct, args.archive)
    else:
        report = verify(o.json_strict(o.regular(args.report)), args.commit, args.report_pin, args.distinct, args.archive)
    b.write_new(args.output, b.encoded(report))
    print(b.canonical(report).decode())


if __name__ == "__main__":
    main()
