"""Disposable Linux process/custody isolation for the actual Phase 21 broker.

Only fixture setup/orchestration is root, inside a fresh network/PID namespace.
Every service uses a distinct numeric UID/GID with no supplementary groups,
capabilities, or privilege gain. No permanent accounts, real secrets or egress.
"""
import argparse
import grp
import http.client
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from deployment.phase21_openbao_fixture import call, isolation, LIMIT, VERSION
from deployment.phase21_transport_identity import (
    FrontServer, Handler, FRONT_PORT, ROLES, client_context, front_request,
    identities, server_certificate,
)
from quantedge.experiment_registry import canonical, digest
from quantedge.phase20_register import candidate, require
from quantedge.phase21_identity import DATA, META, SERVICES, plan
from quantedge.point_in_time_fixture import AUTHORITY

IDS = {name: uid for name, (uid, _) in SERVICES.items()}
IDS.update({"unregistered": 11008, "broker": 11009, "openbao": 11010})
WORKLOADS = [x for x in IDS if x not in ("broker", "openbao")]
MODULE = "deployment.phase21_process_isolation"
TLS_FAILURES = (ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected)

def proc_status(pid):
    return dict(line.split(":", 1) for line in Path("/proc", str(pid), "status").read_text().splitlines() if ":" in line)

def identity(pid, uid):
    s = proc_status(pid)
    require(s["Uid"].split() == [str(uid)] * 4 and s["Gid"].split() == [str(uid)] * 4,
            "UID/GID mismatch")
    require(not s["Groups"].split() and s["NoNewPrivs"].strip() == "1",
            "supplementary groups or privilege gain possible")
    require(all(int(s[name], 16) == 0 for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")),
            "unexpected Linux capabilities")
    return {"uid": uid, "gid": uid, "supplementary_groups": 0, "capabilities": 0, "no_new_privs": True}

def unused_ids():
    require(len(set(IDS.values())) == len(IDS), "principal collision")
    for uid in IDS.values():
        try:
            pwd.getpwuid(uid)
        except KeyError:
            pass
        else:
            raise ValueError("fixture UID already assigned")
        try:
            grp.getgrgid(uid)
        except KeyError:
            pass
        else:
            raise ValueError("fixture GID already assigned")
    for p in Path("/proc").iterdir():
        if p.name.isdigit():
            try:
                s = proc_status(int(p.name))
            except FileNotFoundError:
                continue
            require(not set(IDS.values()).intersection(map(int, s["Uid"].split() + s["Gid"].split())),
                    "fixture principal already active")

def private_dir(path, uid=None):
    path.mkdir(mode=0o700)
    if uid is not None:
        os.chown(path, uid, uid)
    return path

def copy_public(src, dst):
    shutil.copyfile(src, dst)
    dst.chmod(0o444)
    return dst

def copy_credential(src, dst, uid):
    shutil.copyfile(src, dst)
    os.chown(dst, 0, uid)
    dst.chmod(0o440)
    return dst

def credential_dir(root, role):
    p = root / ("credentials-" + role)
    p.mkdir(mode=0o750)
    os.chown(p, 0, IDS[role])
    p.chmod(0o750)
    return p

def copy_source(root):
    source = Path(__file__).resolve().parents[1]
    dest = root / "source"
    dest.mkdir(mode=0o755)
    count = 0
    for package in ("deployment", "quantedge"):
        base = source / package
        for p in sorted(base.rglob("*.py")):
            require(p.is_file() and not p.is_symlink() and p.stat().st_size <= 2 * LIMIT,
                    "unexpected fixture source inventory")
            count += 1
            require(count <= 3000, "bounded fixture source inventory")
            dst = dest / p.relative_to(source)
            dst.parent.mkdir(parents=True, exist_ok=True)
            copy_public(p, dst)
    for p in sorted(dest.rglob("*"), reverse=True):
        if p.is_dir():
            p.chmod(0o555)
    dest.chmod(0o555)
    return dest

def launch(source, home, role, argv, **kw):
    uid = IDS[role]
    return subprocess.Popen(
        ["/usr/bin/setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
         "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", "--no-new-privs", "--", *argv],
        cwd=str(source), env={"PATH": "/usr/bin:/bin", "HOME": str(home), "LANG": "C",
                              "PYTHONPATH": str(source), "PYTHONDONTWRITEBYTECODE": "1"},
        umask=0o077, **kw)

def deny_file(p, *, writing=False):
    try:
        fd = os.open(p, (os.O_WRONLY if writing else os.O_RDONLY) | os.O_NOFOLLOW)
    except PermissionError:
        return
    else:
        os.close(fd)
        raise ValueError("foreign credential or audit file accessible")

def deny_directory(p):
    try:
        os.listdir(p)
    except PermissionError:
        return
    raise ValueError("foreign directory inventory accessible")

def deny_proc(pid):
    for name in ("mem", "environ"):
        try:
            fd = os.open(f"/proc/{pid}/{name}", os.O_RDONLY)
        except PermissionError:
            pass
        else:
            os.close(fd)
            raise ValueError("foreign process memory or environment accessible")
    deny_directory(f"/proc/{pid}/fd")
    try:
        os.kill(pid, 0)
    except PermissionError:
        pass
    else:
        raise ValueError("foreign process signal permission")

def worker(cfg):
    isolation()
    role = cfg["role"]
    p = identity(os.getpid(), IDS[role])
    if cfg["mode"] == "network":
        from deployment.phase21c2_network import probe
        print(canonical({"identity": p, "outcome": probe(cfg["target"])}))
        return
    if cfg["mode"] == "probe":
        for path in cfg["deny_files"]:
            deny_file(path)
            deny_file(path, writing=True)
        for path in cfg["deny_dirs"]:
            deny_directory(path)
        for pid in cfg["deny_pids"]:
            deny_proc(pid)
        if cfg.get("key"):
            # Positive evidence of own credential availability, not its contents.
            require(Path(cfg["key"]).read_bytes().startswith(b"-----BEGIN "), "own credential missing")
            deny_file(cfg["key"], writing=True)
        print(canonical({"identity": p, "file_read_write_denials": 2 * len(cfg["deny_files"]),
                         "directory_denials": len(cfg["deny_dirs"]),
                         "cross_process_denials": 4 * len(cfg["deny_pids"]),
                         "own_key_readable_not_writable": bool(cfg.get("key"))}))
        return
    front_ctx = client_context(cfg["front_server"])
    backend_ctx = client_context(cfg["backend_server"])
    if cfg.get("key"):
        for context in (front_ctx, backend_ctx):
            context.load_cert_chain(cfg["cert"], cfg["key"])
    if cfg["mode"] == "backend":
        try:
            call(backend_ctx, "GET", "/" + DATA, "fabricated-noncredential")
        except TLS_FAILURES:
            print(canonical({"identity": p, "tls_denied": True}))
            return
        raise ValueError("workload reached backend at HTTP layer")
    require(cfg["mode"] == "front", "unknown worker mode")
    try:
        status, body = front_request(front_ctx, cfg["method"], cfg["path"], body=cfg.get("body"),
                                     headers=cfg.get("headers"))
    except TLS_FAILURES:
        print(canonical({"identity": p, "tls_denied": True}))
    else:
        print(canonical({"identity": p, "http_status": status, "body": body}))

def broker(cfg):
    isolation()
    identity(os.getpid(), IDS["broker"])
    credentials = Path(cfg["credentials"])
    upstream = {}
    for role in ROLES:
        ctx = client_context(cfg["backend_server"])
        ctx.load_cert_chain(str(credentials / (role + ".pem")), str(credentials / (role + ".key")))
        status, result = call(ctx, "POST", "/auth/cert/login", data={"name": "qe-" + role})
        require(status == 200, "broker certificate login failed")
        auth = result["auth"]
        require(auth["policies"] == ["qe-" + role] and 0 < auth["lease_duration"] <= 300,
                "broker token grants invalid")
        upstream[role] = (ctx, auth["client_token"])
    with FrontServer(("127.0.0.1", FRONT_PORT), Handler) as server:
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.minimum_version = server.tls.maximum_version = ssl.TLSVersion.TLSv1_3
        server.tls.load_cert_chain(str(credentials / "server.pem"), str(credentials / "server.key"))
        server.tls.load_verify_locations(cafile=cfg["front_ca"])
        server.tls.verify_mode = ssl.CERT_REQUIRED
        server.pins = cfg["pins"]
        server.upstream = upstream
        server.decisions = []
        server.audit_path = Path(cfg["audit"])
        # No login tokens, private keys, or secret values cross this pipe.
        print("READY", flush=True)
        server.serve_forever()

def read_worker(source, homes, role, cfg):
    proc = launch(source, homes[role], role, [sys.executable, "-m", MODULE, "worker"],
                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, _ = proc.communicate(canonical(cfg).encode(), timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate(timeout=5)
        raise ValueError("worker exceeded bounded runtime")
    require(proc.returncode == 0 and 0 < len(out) <= LIMIT,
            "worker failed: " + role + "/" + cfg["mode"] + " status=" + str(proc.returncode))
    obj = json.loads(out)
    require(obj["identity"]["uid"] == IDS[role], "worker identity mismatch")
    return obj

def qualify(binary, commit, network=None):
    candidate(commit)
    require(os.geteuid() == 0 and os.getpid() != 1 and os.getppid() == 1,
            "root fixture orchestrator must be child of private PID namespace init")
    require({n for _, n in socket.if_nameindex()} == {"lo"}, "loopback-only namespace required")
    unused_ids()
    version = subprocess.check_output([str(binary), "version"], timeout=10).decode()
    require(version.startswith("OpenBao v" + VERSION + " ") or version.startswith("OpenBao v" + VERSION + "("),
            "unexpected OpenBao release")
    rows, processes, logs = [], {}, []
    with TemporaryDirectory(prefix="qe21-uid-") as tmp:
        root = Path(tmp)
        root.chmod(0o711)
        source = copy_source(root)
        public = root / "public"; public.mkdir(mode=0o755);public.chmod(0o755)
        issuer = private_dir(root / "issuer")
        back = private_dir(issuer / "backend")
        front = private_dir(issuer / "front")
        back_cert, back_key = server_certificate(back)
        front_cert, front_key = server_certificate(front)
        back_ca, back_ids = identities(issuer / "backend-ids", back_cert, "backend-uid-ca")
        front_ca, front_ids = identities(issuer / "front-ids", front_cert, "front-uid-ca")
        bc = copy_public(back_cert, public / "backend.pem")
        fc = copy_public(front_cert, public / "front.pem")
        bca = copy_public(back_ca, public / "backend-ca.pem")
        fca = copy_public(front_ca, public / "front-ca.pem")
        require(back_ca.read_bytes() != front_ca.read_bytes(), "certificate trust domains overlap")
        creds = {role: credential_dir(root, role) for role in IDS}
        homes = {role: private_dir(root / ("runtime-" + role), uid) for role, uid in IDS.items()}
        for role in ROLES + ("unregistered",):
            cert = front_ids[role][1]
            copy_credential(cert, creds[role] / "client.pem", IDS[role])
            copy_credential(cert.with_suffix(".key"), creds[role] / "client.key", IDS[role])
        for role in ROLES:
            cert = back_ids[role][1]
            copy_credential(cert, creds["broker"] / (role + ".pem"), IDS["broker"])
            copy_credential(cert.with_suffix(".key"), creds["broker"] / (role + ".key"), IDS["broker"])
        for role, cert, key in (("broker", front_cert, front_key), ("openbao", back_cert, back_key)):
            copy_credential(cert, creds[role] / "server.pem", IDS[role])
            copy_credential(key, creds[role] / "server.key", IDS[role])
        bao = copy_public(binary, public / "bao")
        bao.chmod(0o555)
        audit = homes["openbao"] / "audit.jsonl"
        front_audit = homes["broker"] / "front.jsonl"
        for p, role in ((audit, "openbao"), (front_audit, "broker")):
            p.touch(mode=0o600, exist_ok=False)
            os.chown(p, IDS[role], IDS[role])
        config = creds["openbao"] / "server.hcl"
        config.write_text('disable_mlock = true\nui = false\ndisable_clustering = true\n'
                          'unsafe_allow_api_audit_creation = true\nstorage "inmem" {}\n'
                          'api_addr = "https://127.0.0.1:18200"\nlistener "tcp" {\n'
                          ' address = "127.0.0.1:18200"\n tls_cert_file = "' + str(creds["openbao"] / "server.pem")
                          + '"\n tls_key_file = "' + str(creds["openbao"] / "server.key")
                          + '"\n tls_min_version = "tls13"\n tls_require_and_verify_client_cert = true\n'
                          ' tls_client_ca_file = "' + str(bca) + '"\n}\n')
        os.chown(config, 0, IDS["openbao"]);config.chmod(0o440)
        def spawn(role, argv, *, pipe=False):
            log = (issuer / (role + ".log")).open("wb")
            logs.append(log)
            proc = launch(source, homes[role], role, argv, stdin=subprocess.PIPE if pipe else subprocess.DEVNULL,
                          stdout=subprocess.PIPE if pipe else log, stderr=log)
            processes[role] = proc
            return proc
        admin_ctx = back_ids["unregistered"][0]
        def upstream(name, method, path, token=None, data=None, expected=(200, 204)):
            status, obj = call(admin_ctx, method, path, token, data)
            require(status in expected, "unexpected backend status in " + name + ": " + str(status))
            rows.append({"case": name, "http_status": status})
            return obj
        def cfg(role, mode, **extra):
            result = {"role": role, "mode": mode, "front_server": str(fc), "backend_server": str(bc), **extra}
            if role in ROLES + ("unregistered",):
                result.update({"cert": str(creds[role] / "client.pem"), "key": str(creds[role] / "client.key")})
            return result
        def query(role, mode, **extra):
            return read_worker(source, homes, role, cfg(role, mode, **extra))
        try:
            server = spawn("openbao", [str(bao), "server", "-config", str(config)])
            for _ in range(100):
                require(server.poll() is None, "isolated OpenBao exited")
                try:
                    if call(admin_ctx, "GET", "/sys/health")[0] in (200, 501, 503):
                        break
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(.1)
            else:
                raise ValueError("isolated OpenBao not ready")
            init = upstream("initialize", "PUT", "/sys/init", data={"secret_shares": 1, "secret_threshold": 1})
            admin, unseal = init["root_token"], init["keys_base64"][0]
            require(upstream("unseal", "PUT", "/sys/unseal", data={"key": unseal})["sealed"] is False,
                    "isolated unseal failed")
            upstream("audit_enable", "PUT", "/sys/audit/qe-file", admin,
                     {"type": "file", "options": {"file_path": str(audit), "log_raw": "false"}})
            upstream("mount", "POST", "/sys/mounts/qe-provider", admin, {"type": "kv", "options": {"version": "2"}})
            upstream("cas_required", "POST", "/qe-provider/config", admin, {"cas_required": True})
            for role, doc in plan(commit)["acl_documents"].items():
                upstream("policy_" + role, "PUT", "/sys/policies/acl/qe-" + role, admin, {"policy": canonical(doc)})
            upstream("cert_enable", "POST", "/sys/auth/cert", admin, {"type": "cert"})
            for role in ROLES:
                upstream("enroll_" + role, "POST", "/auth/cert/certs/qe-" + role, admin,
                         {"certificate": back_ids[role][1].read_text(), "allowed_common_names": [role],
                          "token_policies": ["qe-" + role], "token_no_default_policy": True,
                          "token_ttl": "300s", "token_max_ttl": "300s", "token_explicit_max_ttl": "300s",
                          "token_type": "service", "token_bound_cidrs": ["127.0.0.1/32"]})
            proxy = spawn("broker", [sys.executable, "-m", MODULE, "broker"], pipe=True)
            proxy.stdin.write(canonical({"credentials": str(creds["broker"]), "backend_server": str(bc),
                                         "front_ca": str(fca), "pins": {front_ids[r][2]: r for r in ROLES},
                                         "audit": str(front_audit)}).encode())
            proxy.stdin.close()
            # Use bounded readiness polling, never expose broker log contents.
            import select
            ready, _, _ = select.select([proxy.stdout], [], [], 20)
            require(bool(ready) and proxy.stdout.readline(32) == b"READY\n" and proxy.poll() is None,
                    "isolated broker not ready")
            for role in WORKLOADS:
                spawn(role, [sys.executable, "-c", "import time;time.sleep(180)"])
            # Wait until every dropped process has exec'd. Check kernel status,
            # not the command line, and do not report numeric PIDs.
            for _ in range(100):
                try:
                    principals = {role: identity(p.pid, IDS[role]) for role, p in processes.items()}
                    break
                except (ValueError, FileNotFoundError):
                    require(all(p.poll() is None for p in processes.values()), "isolated principal exited")
                    time.sleep(.05)
            else:
                raise ValueError("Linux identity qualification failed")
            probe_counts = {"file_read_write_denials": 0, "directory_denials": 0, "cross_process_denials": 0}
            custody_files = {r: sorted(str(p) for p in creds[r].iterdir() if p.is_file()) for r in IDS}
            custody_files["openbao"].append(str(audit))
            custody_files["broker"].append(str(front_audit))
            issuer_files = [str(back_key), str(front_key), str(issuer / "backend-ids" / "ca.key"),
                            str(issuer / "front-ids" / "ca.key"),
                            str(back_ids["unregistered"][1].with_suffix(".key"))]
            for role in IDS:
                own = {"key": str(creds[role] / "server.key")} if role in ("broker", "openbao") else {}
                obj = query(role, "probe", **own,
                            deny_files=issuer_files + [f for r, fs in custody_files.items() if r != role for f in fs],
                            deny_dirs=[str(issuer)] + [str(p) for r, p in creds.items() if r != role]
                                      + [str(p) for r, p in homes.items() if r != role],
                            deny_pids=[p.pid for r, p in processes.items() if r != role])
                require(obj["own_key_readable_not_writable"] == (role in ROLES + ("unregistered", "broker", "openbao")),
                        "workload credential inventory mismatch")
                for name in probe_counts:
                    probe_counts[name] += obj[name]
                rows.append({"case": "kernel_credential_and_process_denials_" + role, "pass": True,
                             **{name: obj[name] for name in probe_counts}})
                if role in WORKLOADS:
                    require(query(role, "backend")["tls_denied"], "direct backend transport not denied")
                    rows.append({"case": "direct_backend_tls_denied_" + role, "pass": True})
            def req(name, role, method, path, expected=None, body=None, headers=None):
                obj = query(role, "front", method=method, path=path, body=body, headers=headers)
                if expected is None:
                    require(obj.get("tls_denied") is True, "expected unauthenticated TLS denial")
                else:
                    require(obj.get("http_status") == expected, "unexpected role response in " + name)
                rows.append({"case": name, "http_status": expected})
                return obj.get("body")
            v1, v2 = ("fabricated-" + secrets.token_hex(24) for _ in range(2))
            require(req("distinct_uid_create", "custodian", "POST", "/" + DATA, 200,
                        {"cas": 0, "fixture": v1}) == {"version": 1}, "isolated create mismatch")
            require(req("distinct_uid_gateway_read", "gateway", "GET", "/" + DATA, 200)
                    == {"fixture": v1, "version": 1}, "isolated read mismatch")
            require(req("distinct_uid_auditor_metadata", "auditor", "GET", "/" + META, 200)
                    == {"version": 1}, "isolated metadata mismatch")
            for role in ROLES:
                for method, path in (("GET", "/" + DATA), ("POST", "/" + DATA), ("GET", "/" + META),
                                     ("GET", "/auth/token/lookup-self")):
                    if (role, method, path) not in {("gateway", "GET", "/" + DATA),
                                                      ("custodian", "POST", "/" + DATA),
                                                      ("auditor", "GET", "/" + META)}:
                        require(req("distinct_uid_role_denial_" + str(len(rows)), role, method, path, 403)
                                == {"error": "denied"}, "role failure disclosure")
            for role in WORKLOADS:
                if role not in ROLES:
                    req("no_policy_front_denied_" + role, role, "GET", "/" + DATA,
                        403 if role == "unregistered" else None)
            req("caller_bearer_injection_denied", "gateway", "GET", "/" + DATA, 403,
                headers={"X-Vault-Token": "fabricated-noncredential"})
            require(req("distinct_uid_rotate", "custodian", "POST", "/" + DATA, 200,
                        {"cas": 1, "fixture": v2}) == {"version": 2}, "isolated rotation mismatch")
            req("distinct_uid_stale_cas_denied", "custodian", "POST", "/" + DATA, 400,
                {"cas": 1, "fixture": v1})
            require(req("distinct_uid_final_state", "gateway", "GET", "/" + DATA, 200)
                    == {"fixture": v2, "version": 2}, "isolated final version mismatch")
            upstream("remove_root_authority", "POST", "/auth/token/revoke-self", admin)
            upstream("revoked_root_denied", "GET", "/sys/mounts", admin, expected=(403,))
            private_values = [admin, unseal, v1, v2]
            integrated = None
            if network is not None:
                integrated, v3 = network.exercise(query, req, processes, IDS, v2)
                private_values.append(v3)
            for path in (audit, front_audit):
                require(0 < path.stat().st_size <= 16 * LIMIT, "bounded audit evidence required")
                require(all(x.encode() not in path.read_bytes() for x in private_values),
                        "plaintext fixture material in isolate audit")
            back_events = [json.loads(x) for x in audit.read_bytes().splitlines()]
            front_events = [json.loads(x) for x in front_audit.read_bytes().splitlines()]
            intents = {e["request_id"] for e in front_events if e["phase"] == "intent"}
            outcomes = {e["request_id"] for e in front_events if e["phase"] == "outcome"}
            require(intents and intents <= outcomes, "isolated audit intent/outcome mismatch")
            require({"request", "response"} <= {e["type"] for e in back_events}, "isolated backend audit missing")
            report = dict({"classification": "PHASE21_LINUX_DISTINCT_UID_ISOLATED_FIXTURE_ONLY",
                         "candidate_commit": commit, "principals": principals, "case_count": len(rows), "cases": rows,
                         "probe_counts": probe_counts, "actual_openbao_mtls": True,
                         "root_owned_read_only_credentials": True, "non_root_runtime_processes": True,
                         "zero_capabilities_no_new_privs": True, "no_persistent_accounts_created": True,
                         "backend_audit_event_count": len(back_events), "front_audit_event_count": len(front_events),
                         "trusted_broker_process_contains_all_role_tokens": True,
                         "root_or_kernel_compromise": "OUT_OF_SCOPE",
                         "production_host_isolation": "NOT_ESTABLISHED", "independent_D7": "BLOCKED",
                         "actual_provider_credential_loaded": False, "provider_connected": False, **AUTHORITY})
            if integrated is not None:
                report["classification"] = "PHASE21C2_INTEGRATED_DISTINCT_UID_MTLS_OPENBAO_NETWORK_FIXTURE_ONLY"
                report["integrated_network"] = integrated
            return report
        finally:
            for p in reversed(list(processes.values())):
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=5)
                if p.stdout:
                    p.stdout.close()
                if p.stdin and not p.stdin.closed:
                    p.stdin.close()
            for f in logs:
                f.close()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("qualify", "worker", "broker"))
    p.add_argument("--binary", type=Path)
    p.add_argument("--commit")
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    if a.mode == "worker":
        worker(json.load(sys.stdin))
    elif a.mode == "broker":
        broker(json.load(sys.stdin))
    else:
        require(a.binary is not None and a.output is not None, "qualification arguments required")
        report = qualify(a.binary, a.commit)
        report["sha256"] = digest(report)
        with a.output.open("x") as f:
            f.write(canonical(report) + "\n")
        print(canonical({key: report[key] for key in ("classification", "candidate_commit", "case_count",
                                                       "probe_counts", "backend_audit_event_count",
                                                       "front_audit_event_count", "independent_D7", "promotion")}))

if __name__ == "__main__":
    main()

