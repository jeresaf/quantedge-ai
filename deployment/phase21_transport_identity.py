"""Disposable two-boundary mTLS and bearer containment qualification.

A front-door certificate identifies a role, never a caller-supplied identity.
Only broker-owned certificates can reach the separately initialized Bao listener.
Keys, tokens and fabricated secrets are never exported. This is a same-UID
loopback fixture, not a production proxy or a proof of host-process isolation.
"""
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import stat
from pathlib import Path
import secrets
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import time

from deployment.phase21_openbao_fixture import call, isolation, LIMIT
from deployment.phase21_workload_identity import openssl, issue_client
from quantedge.experiment_registry import canonical, digest
from quantedge.phase20_register import candidate, require
from quantedge.phase21_identity import DATA, META, plan

FRONT_PORT = 18201
ROLES = ("gateway", "custodian", "auditor")
ROUTES = {
    ("gateway", "GET", "/" + DATA): "read",
    ("custodian", "POST", "/" + DATA): "rotate",
    ("auditor", "GET", "/" + META): "metadata",
}
MAX_BODY = 4096

def server_certificate(root):
    cert, key = root / "server.pem", root / "server.key"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout", key, "-out", cert)
    key.chmod(0o600)
    return cert, key

def identities(root, server_cert, label):
    root.mkdir(mode=0o700)
    ca, key = root / "ca.pem", root / "ca.key"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=qe21-" + label,
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", key, "-out", ca)
    key.chmod(0o600)
    output = {}
    for role in (*ROLES, "unregistered"):
        cert, secret = issue_client(root, ca, key, role)
        ctx = client_context(server_cert)
        ctx.load_cert_chain(str(cert), str(secret))
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        output[role] = (ctx, cert, pin)
    return ca, output

def client_context(cert):
    ctx = ssl.create_default_context(cafile=str(cert))
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return ctx

def front_request(ctx, method, path, *, body=None, headers=None):
    conn = http.client.HTTPSConnection("127.0.0.1", FRONT_PORT, context=ctx, timeout=5)
    try:
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        conn.request(method, path, None if body is None else canonical(body).encode(), h)
        r = conn.getresponse()
        raw = r.read(LIMIT + 1)
        require(len(raw) <= LIMIT, "front response exceeds limit")
        return r.status, json.loads(raw) if raw else {}
    finally:
        conn.close()

class FrontServer(HTTPServer):
    # Complete TLS on the accepted socket with a bounded handshake; no cleartext
    # listener and no forwarded certificate/role/credential headers.
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(5)
        try:
            return self.tls.wrap_socket(sock, server_side=True), addr
        except BaseException:
            sock.close()
            raise

def durable_front_record(path, event):
    # A private, pre-created regular file, neither a symlink nor an implicit
    # replacement on failure. The caller must not forward if intent persistence
    # fails. Completion is persisted before revealing any response.
    raw = (canonical(event) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or st.st_mode & 0o077 or st.st_size + len(raw) > 16 * LIMIT):
            raise OSError("front audit sink violates custody or size constraints")
        if os.write(fd, raw) != len(raw):
            raise OSError("short audit write")
        os.fsync(fd)
    finally:
        os.close(fd)

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    def log_message(self, *args):
        pass
    def reply(self, status, obj, role, action):
        event = {"request_id": self.request_id, "phase": "outcome", "role": role,
                 "action": action, "status": status}
        persisted = True
        try:
            durable_front_record(self.server.audit_path, event)
        except OSError:
            # Upstream may already have committed if the outcome write fails.
            # Never release its response, or claim a rollback; reconcile CAS.
            persisted = False
            status, obj = 503, {"error": "audit unavailable"}
        self.server.decisions.append({"role": role, "action": action, "status": status,
                                      "outcome_persisted": persisted})
        raw = canonical(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def process(self):
        gate = getattr(self.server, "rotation_gate", None)
        if gate is None:
            return self.process_unlocked()
        with gate.admission(getattr(self.server, "rotation_binding", {})) as active:
            matches = getattr(self.server, "rotation_material_matches", None)
            if active is not None and matches is not None:
                try:
                    if not matches(active):
                        active = None
                except (OSError, ValueError, TypeError, KeyError):
                    active = None
            if active is None:
                self.request_id = secrets.token_hex(16)
                return self.reply(503, {"error": "rotation unavailable"}, "unknown", "rotation_locked")
            return self.process_unlocked()

    def process_unlocked(self):
        self.request_id = secrets.token_hex(16)
        der = self.connection.getpeercert(binary_form=True)
        role = self.server.pins.get(hashlib.sha256(der).hexdigest()) if der else None
        action = ROUTES.get((role, self.command, self.path))
        # Reject unrecognized headers rather than forwarding any caller content.
        allowed = {"host", "accept-encoding", "content-type", "content-length"}
        names = [x.lower() for x in self.headers.keys()]
        if role is None or action is None or set(names) - allowed or len(set(names)) != len(names):
            return self.reply(403, {"error": "denied"}, role or "unknown", "denied")
        lengths = self.headers.get_all("Content-Length", [])
        try:
            n = int(lengths[0]) if lengths else 0
            if not 0 <= n <= MAX_BODY:
                raise ValueError()
            if action == "rotate":
                if self.headers.get("Content-Type") != "application/json" or not n:
                    raise ValueError()
                raw = self.rfile.read(n)
                if len(raw) != n:
                    raise ValueError()
                obj = json.loads(raw)
                if (type(obj) is not dict or set(obj) != {"cas", "fixture"}
                        or type(obj["cas"]) is not int or not 0 <= obj["cas"] <= 100
                        or type(obj["fixture"]) is not str
                        or not obj["fixture"].startswith("fabricated-")
                        or len(obj["fixture"]) > 128):
                    raise ValueError()
                payload = {"options": {"cas": obj["cas"]}, "data": {"fixture": obj["fixture"]}}
            else:
                if n:
                    raise ValueError()
                payload = None
        except (ValueError, OSError, UnicodeError):
            return self.reply(400, {"error": "invalid request"}, role, action)
        try:
            durable_front_record(self.server.audit_path, {"request_id": self.request_id,
                                 "phase": "intent", "role": role, "action": action})
        except OSError:
            return self.reply(503, {"error": "audit unavailable"}, role, action)
        ctx, token = self.server.upstream[role]
        try:
            status, data = call(ctx, self.command, self.path, token, payload)
            if status != 200:
                return self.reply(status if status in (400, 403, 404) else 503,
                                  {"error": "upstream denied"}, role, action)
            if action == "read":
                d = data["data"]
                result = {"fixture": d["data"]["fixture"], "version": d["metadata"]["version"]}
            elif action == "metadata":
                result = {"version": data["data"]["current_version"]}
            else:
                result = {"version": data["data"]["version"]}
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            return self.reply(503, {"error": "upstream unavailable"}, role, action)
        return self.reply(200, result, role, action)

    do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = do_HEAD = process

def qualify(binary, commit, c6=None):
    candidate(commit)
    isolation()
    binary = Path(binary).resolve(strict=True)
    rows, private = [], []
    with TemporaryDirectory(prefix="qe21-mtls-") as tmp:
        root = Path(tmp)
        back_cert, back_key = server_certificate(root)
        front = root / "front"
        front.mkdir(mode=0o700)
        front_cert, front_key = server_certificate(front)
        back_ca, back_ids = identities(root / "broker-identities", back_cert, "backend-ca")
        front_ca, front_ids = identities(root / "workload-identities", front_cert, "workload-ca")
        # Trust roots are distinct; the front-door workload identities are not
        # valid on the upstream listener, even with a stolen bearer token.
        require(back_ca.read_bytes() != front_ca.read_bytes(), "trust domains overlap")
        admin_ctx = back_ids["unregistered"][0]
        audit = root / "audit.jsonl"
        audit_secondary = root / "audit-secondary.jsonl"
        front_audit = front / "decisions.jsonl"
        # Pre-create private files and prevent the driver from attempting chmod on
        # the deliberately substituted /dev/full device during failure injection.
        for sink in (audit, audit_secondary, front_audit):
            sink.touch(mode=0o600, exist_ok=False)
        config = root / "server.hcl"
        config.write_text('disable_mlock = true\nui = false\ndisable_clustering = true\n'
                          'unsafe_allow_api_audit_creation = true\nstorage "inmem" {}\n'
                          'api_addr = "https://127.0.0.1:18200"\nlistener "tcp" {\n'
                          ' address = "127.0.0.1:18200"\n tls_cert_file = "' + str(back_cert)
                          + '"\n tls_key_file = "' + str(back_key)
                          + '"\n tls_min_version = "tls13"\n tls_require_and_verify_client_cert = true\n'
                          ' tls_client_ca_file = "' + str(back_ca) + '"\n}\n')
        def upstream(name, method, path, token=None, data=None, expected=(200, 204), ctx=admin_ctx):
            status, obj = call(ctx, method, path, token, data)
            require(status in expected, "unexpected upstream status in " + name + ": " + str(status))
            rows.append({"case": name, "http_status": status})
            return obj
        with (root / "server.log").open("wb") as log:
            proc = subprocess.Popen([str(binary), "server", "-config", str(config)], stdout=log, stderr=log,
                                    env={"PATH": "/usr/bin:/bin", "HOME": tmp, "LANG": "C"})
            try:
                for _ in range(100):
                    require(proc.poll() is None, "mandatory listener exited")
                    try:
                        status, _ = call(admin_ctx, "GET", "/sys/health")
                        if status in (200, 501, 503):
                            break
                    except (OSError, http.client.HTTPException):
                        pass
                    time.sleep(.1)
                else:
                    raise ValueError("mandatory listener not ready")
                init = upstream("initialize", "PUT", "/sys/init", data={"secret_shares": 1, "secret_threshold": 1})
                admin, unseal = init["root_token"], init["keys_base64"][0]
                private.extend([admin, unseal])
                require(upstream("unseal", "PUT", "/sys/unseal", data={"key": unseal})["sealed"] is False, "unseal failed")
                upstream("audit_enable", "PUT", "/sys/audit/qe-file", admin,
                         {"type": "file", "options": {"file_path": str(audit), "log_raw": "false", "mode": "0000"}})
                upstream("mount", "POST", "/sys/mounts/qe-provider", admin, {"type": "kv", "options": {"version": "2"}})
                upstream("cas_required", "POST", "/qe-provider/config", admin, {"cas_required": True})
                for role, doc in plan(commit)["acl_documents"].items():
                    upstream("policy_" + role, "PUT", "/sys/policies/acl/qe-" + role, admin, {"policy": canonical(doc)})
                upstream("enable_cert_auth", "POST", "/sys/auth/cert", admin, {"type": "cert"})
                tokens = {}
                for role in ROLES:
                    ctx, cert, _ = back_ids[role]
                    upstream("broker_enroll_" + role, "POST", "/auth/cert/certs/qe-" + role, admin,
                             {"certificate": cert.read_text(), "allowed_common_names": [role],
                              "token_policies": ["qe-" + role], "token_no_default_policy": True,
                              "token_ttl": "300s", "token_max_ttl": "300s",
                              "token_explicit_max_ttl": "300s", "token_type": "service",
                              "token_bound_cidrs": ["127.0.0.1/32"]})
                    auth = upstream("broker_login_" + role, "POST", "/auth/cert/login",
                                    data={"name": "qe-" + role}, ctx=ctx)["auth"]
                    require(auth["policies"] == ["qe-" + role] and 0 < auth["lease_duration"] <= 300,
                            "broker policy or TTL mismatch")
                    tokens[role] = auth["client_token"]
                    private.append(tokens[role])
                def tls_denied(name, fn):
                    # A verified listener or front door must refuse before HTTP.
                    try:
                        fn()
                    except (ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
                        rows.append({"case": name, "http_status": None, "transport_denied": True})
                    else:
                        raise ValueError("TLS accepted in " + name)
                no_back = client_context(back_cert)
                tls_denied("backend_no_client_cert_stolen_token", lambda: call(no_back, "GET", "/" + DATA, tokens["gateway"]))
                # Rebuild contexts with the backend server as trust anchor but
                # client-side workload certificates. Failures are client trust,
                # not a false positive caused by the wrong server trust root.
                for role in (*ROLES, "unregistered"):
                    wrong = client_context(back_cert)
                    cert = front_ids[role][1]
                    wrong.load_cert_chain(str(cert), str(cert.with_suffix(".key")))
                    tls_denied("backend_workload_" + role + "_stolen_token",
                               lambda: call(wrong, "GET", "/" + DATA, tokens["gateway"]))
                with FrontServer(("127.0.0.1", FRONT_PORT), Handler) as broker:
                    broker.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    broker.tls.minimum_version = broker.tls.maximum_version = ssl.TLSVersion.TLSv1_3
                    broker.tls.load_cert_chain(str(front_cert), str(front_key))
                    broker.tls.load_verify_locations(cafile=str(front_ca))
                    broker.tls.verify_mode = ssl.CERT_REQUIRED
                    broker.pins = {front_ids[r][2]: r for r in ROLES}
                    broker.upstream = {r: (back_ids[r][0], tokens[r]) for r in ROLES}
                    broker.decisions = []
                    broker.audit_path = front_audit
                    thread = Thread(target=broker.serve_forever, daemon=True)
                    thread.start()
                    try:
                        def request(name, role, method, path, expected=200, **kw):
                            status, obj = front_request(front_ids[role][0], method, path, **kw)
                            require(status == expected, "unexpected front status in " + name + ": " + str(status))
                            require(not any(t in canonical(obj) for t in tokens.values()), "front token disclosure")
                            rows.append({"case": name, "http_status": status})
                            return obj
                        tls_denied("front_no_client_certificate", lambda: front_request(client_context(front_cert), "GET", "/" + DATA))
                        alien = client_context(front_cert)
                        back_leaf = back_ids["gateway"][1]
                        alien.load_cert_chain(str(back_leaf), str(back_leaf.with_suffix(".key")))
                        tls_denied("front_backend_certificate_denied", lambda: front_request(alien, "GET", "/" + DATA))
                        request("front_unregistered_same_ca", "unregistered", "GET", "/" + DATA, 403)
                        v1, v2 = ("fabricated-" + secrets.token_hex(24) for _ in range(2))
                        private.extend([v1, v2])
                        require(request("front_custodian_create", "custodian", "POST", "/" + DATA,
                                        body={"cas": 0, "fixture": v1}) == {"version": 1}, "create mismatch")
                        require(request("front_gateway_read", "gateway", "GET", "/" + DATA)
                                == {"fixture": v1, "version": 1}, "read mismatch")
                        require(request("front_auditor_metadata", "auditor", "GET", "/" + META)
                                == {"version": 1}, "metadata mismatch")
                        for role in ROLES:
                            for method, path in (("GET", "/" + DATA), ("POST", "/" + DATA), ("GET", "/" + META),
                                                 ("DELETE", "/" + DATA), ("GET", "/auth/token/lookup-self"),
                                                 ("GET", "/" + DATA + "?version=1"), ("GET", "/" + DATA + "/extra")):
                                if (role, method, path) not in ROUTES:
                                    request("deny_" + role + "_" + method + "_" + str(len(rows)), role, method, path, 403)
                        for header, injected in (("X-Vault-Token", tokens["gateway"]),
                                                 ("Authorization", "Bearer " + tokens["gateway"]),
                                                 ("X-Forwarded-Client-Cert", front_ids["gateway"][2]),
                                                 ("X-Role", "gateway")):
                            for role, method, path, payload in (
                                ("auditor", "GET", "/" + META, None),
                                ("custodian", "POST", "/" + DATA, {"cas": 1, "fixture": v2}),
                                ("gateway", "GET", "/" + DATA, None),
                            ):
                                request("reject_header_" + header + "_" + role, role, method,
                                        path, 403, body=payload, headers={header: injected})
                        request("cross_role_stolen_gateway_token", "auditor", "GET", "/" + DATA,
                                403, headers={"X-Vault-Token": tokens["gateway"]})
                        # Native bearer semantics still apply within the broker
                        # trust domain. Record rather than disguise that limit.
                        observed = upstream("trusted_broker_cert_with_gateway_bearer_observed",
                                            "GET", "/" + DATA, tokens["gateway"], ctx=back_ids["auditor"][0])
                        require(observed["data"]["data"]["fixture"] == v1, "native bearer observation mismatch")
                        request("reject_malformed_write", "custodian", "POST", "/" + DATA, 400,
                                body={"cas": True, "fixture": v2})
                        require(request("front_custodian_rotate", "custodian", "POST", "/" + DATA,
                                        body={"cas": 1, "fixture": v2}) == {"version": 2}, "rotate mismatch")
                        request("front_stale_cas", "custodian", "POST", "/" + DATA, 400,
                                body={"cas": 1, "fixture": v1})
                        require(request("front_gateway_read_v2", "gateway", "GET", "/" + DATA)
                                == {"fixture": v2, "version": 2}, "version mismatch")
                        from deployment.phase21_audit_outage import exercise as exercise_audit
                        audit_start = len(rows)
                        outage = exercise_audit(proc, audit, audit_secondary, upstream, request,
                                                admin, admin_ctx, back_ids, tokens, private, v2,
                                                front_audit, rows)
                        outage["case_count"] = len(rows) - audit_start
                        from deployment.phase21_certificate_lifecycle import exercise as exercise_certificates
                        cert_start = len(rows)
                        expected_state = request("certificate_pre_rotation_read", "gateway", "GET", "/" + DATA)
                        require(expected_state["version"] == 3, "unexpected pre-rotation version")
                        lifecycle = exercise_certificates(root, broker, front_cert, front_key, front_ca,
                                                          back_cert, back_ca, front_ids, back_ids, tokens,
                                                          admin, upstream, tls_denied, private, rows, expected_state, c6=c6)
                        lifecycle["case_count"] = len(rows) - cert_start
                        # Revocation must deny even a still-valid replacement front certificate.
                        upstream("revoke_gateway", "POST", "/auth/token/revoke", admin, {"token": tokens["gateway"]})
                        request("front_revoked_upstream_token", "gateway", "GET", "/" + DATA, 403)
                        del broker.pins[front_ids["auditor"][2]]
                        request("front_removed_leaf_pin", "auditor", "GET", "/" + META, 403)
                    finally:
                        broker.shutdown()
                        thread.join(timeout=5)
                        require(not thread.is_alive(), "front server did not stop")
                    decisions = broker.decisions
                for role in ("custodian", "auditor"):
                    upstream("revoke_" + role, "POST", "/auth/token/revoke", admin, {"token": tokens[role]})
                upstream("revoke_root", "POST", "/auth/token/revoke-self", admin)
                require(audit.is_file() and 0 < audit.stat().st_size <= 16 * LIMIT, "bounded audit required")
                raw = audit.read_bytes()
                secondary_raw = audit_secondary.read_bytes()
                front_raw = front_audit.read_bytes()
                require(0 < len(secondary_raw) <= 16 * LIMIT and 0 < len(front_raw) <= 16 * LIMIT,
                        "bounded redundant audit evidence required")
                require(all(v.encode() not in raw + secondary_raw + front_raw + canonical(decisions).encode()
                            for v in private), "private fixture material in audit")
                events = [json.loads(line) for line in raw.splitlines()]
                secondary_events = [json.loads(line) for line in secondary_raw.splitlines()]
                front_events = [json.loads(line) for line in front_raw.splitlines()]
                front_outcomes = {e["request_id"] for e in front_events if e["phase"] == "outcome"}
                require(all(e["request_id"] in front_outcomes for e in front_events if e["phase"] == "intent"),
                        "healthy front audit intent lacks outcome")
                require(sum(not d["outcome_persisted"] for d in decisions) == 3,
                        "unexpected front audit persistence failure inventory")
                require({"request", "response"} <= {e["type"] for e in events}, "audit coverage missing")
                result = {
                    "classification": "PHASE21_MTLS_BROKER_ISOLATED_FIXTURE_ONLY",
                    "candidate_commit": commit, "cases": rows, "case_count": len(rows),
                    "front_decisions": decisions, "backend_audit_event_count": len(events),
                    "front_mtls": True, "mandatory_backend_mtls": True, "separate_client_trust_roots": True,
                    "front_role_leaf_pinning": True, "caller_bearer_rejected": True,
                    "backend_tokens_not_exported": True, "workload_direct_backend_denied": True,
                    "same_uid_loopback_fixture": True, "host_process_isolation": "NOT_TESTED",
                    "native_bearer_replay_with_trusted_backend_certificate_observed": True,
                    "audit_outage_denial": "ISOLATED_ACTUAL_FILE_DEVICE_FAILURE_PASS",
                    "audit_outage_qualification": outage,
                    "certificate_lifecycle_qualification": lifecycle,
                    "secondary_audit_event_count": len(secondary_events),
                    "durable_front_audit_event_count": len(front_events),
                    "production_identity": "NOT_ESTABLISHED",
                    "actual_provider_credential_loaded": False, "provider_connected": False,
                    "promotion": "BLOCKED", "independent_D7": "BLOCKED",
                }
                return dict(result, sha256=digest(result))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
