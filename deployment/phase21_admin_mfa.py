"""Actual OpenBao administrative login MFA on a disposable mandatory-mTLS listener.

Two named fixture administrators have distinct password/TOTP factors and scoped
ACLs. A recovery officer can submit a scoped suspension request, but cannot mutate
identity state. Bootstrap root separately approves suspension, revocation and factor replacement.
Root bypass, human approval and production identity/issuer custody are not
qualified. No user credential, external endpoint or provider is accepted.
"""
import base64
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import secrets
import ssl
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.parse import parse_qs, urlsplit
import uuid

from deployment.phase21_openbao_fixture import call, isolation, LIMIT, VERSION
from deployment.phase21_transport_identity import client_context, server_certificate
from deployment.phase21_workload_identity import openssl
from quantedge.experiment_registry import canonical, digest
from quantedge.phase20_register import candidate, require
from quantedge.phase21_identity import DATA
from quantedge.point_in_time_fixture import AUTHORITY

MOUNT = "qe-admin"
METHOD = "/identity/mfa/method/totp"
ENFORCEMENT = "/identity/mfa/login-enforcement/qe-admin-mandatory"
TUNE = "/sys/mounts/qe-admin-sandbox/tune"
RECOVERY_REQUEST = "/qe-admin-recovery/suspend-operator"
DESCRIPTION = "qe21-admin-fixture-approved"
PERIOD = 15
DIGITS = 8
OPERATOR_TTL = 20
RECOVERY_TTL = 90
DENIED = (400, 403)
USERS = ("operator", "recovery", "unenrolled")
TLS_FAILURES = (ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected)

def totp(key, counter):
    """RFC 6238 using the explicitly enrolled SHA-256/eight-digit profile."""
    mac = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha256).digest()
    offset = mac[-1] & 15
    number = int.from_bytes(mac[offset:offset + 4], "big") & 0x7fffffff
    return str(number % (10 ** DIGITS)).zfill(DIGITS)

def current_code(key, *, after=None):
    # Avoid crossing a counter boundary during validation/replay checks.
    for _ in range(3):
        now = time.time()
        counter = int(now // PERIOD)
        remaining = PERIOD - now % PERIOD
        if (after is None or counter > after) and remaining >= 7:
            return totp(key, counter), counter
        time.sleep(remaining + .15)
    raise ValueError("bounded TOTP window unavailable")

def enrollment(data, private):
    url = data["url"]
    info = urlsplit(url)
    params = parse_qs(info.query)
    require(info.scheme == "otpauth" and info.netloc == "totp"
            and params.get("algorithm") == ["SHA256"]
            and params.get("digits") == [str(DIGITS)]
            and params.get("period") == [str(PERIOD)], "unexpected TOTP enrollment profile")
    seed = params["secret"][0]
    key = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    require(len(key) >= 20, "insufficient fixture TOTP key size")
    private.extend([url, seed])
    if data.get("barcode"):
        private.append(data["barcode"])
    return key

def check_no_token(obj):
    auth = obj.get("auth") or {}
    require(not auth.get("client_token") and not auth.get("accessor"),
            "a failed/incomplete authentication issued credentials")

def admin_tls(root, cert):
    ca = root / "admin-ca.pem"
    ca_key = root / "admin-ca.key"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=qe21-disposable-admin-ca",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", ca_key, "-out", ca)
    ca_key.chmod(0o600)
    ext = root / "client.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
    contexts = {}
    for serial, role in enumerate(("bootstrap", *USERS), 1):
        leaf, key, csr = (root / (role + suffix) for suffix in (".pem", ".key", ".csr"))
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=qe21-" + role,
                "-keyout", key, "-out", csr)
        key.chmod(0o600)
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", str(serial),
                "-days", "1", "-sha256", "-extfile", ext, "-out", leaf)
        ctx = client_context(cert)
        ctx.load_cert_chain(str(leaf), str(key))
        contexts[role] = ctx
    return ca, contexts

def qualify(binary, commit):
    candidate(commit)
    isolation()
    binary = Path(binary).resolve(strict=True)
    version = subprocess.check_output([str(binary), "version"], timeout=10).decode()
    require(version.startswith("OpenBao v" + VERSION + " ") or version.startswith("OpenBao v" + VERSION + "("),
            "unexpected OpenBao release")
    rows, private, codes = [], [], []
    with TemporaryDirectory(prefix="qe21-mfa-") as tmp:
        root = Path(tmp)
        cert, key = server_certificate(root)
        ca, ctx = admin_tls(root, cert)
        audit = root / "audit.jsonl"
        conf = root / "server.hcl"
        conf.write_text('disable_mlock = true\nui = false\ndisable_clustering = true\n'
                        'unsafe_allow_api_audit_creation = true\nstorage "inmem" {}\n'
                        'api_addr = "https://127.0.0.1:18200"\nlistener "tcp" {\n'
                        ' address = "127.0.0.1:18200"\n tls_cert_file = "' + str(cert)
                        + '"\n tls_key_file = "' + str(key)
                        + '"\n tls_min_version = "tls13"\n tls_require_and_verify_client_cert = true\n'
                        ' tls_client_ca_file = "' + str(ca) + '"\n}\n')
        def check(name, method, path, token=None, data=None, expected=(200, 204), role="bootstrap"):
            status, obj = call(ctx[role], method, path, token, data)
            require(status in expected, "unexpected admin MFA status in " + name + ": " + str(status))
            rows.append({"case": name, "http_status": status})
            return obj
        with (root / "server.log").open("wb") as log:
            proc = subprocess.Popen([str(binary), "server", "-config", str(conf)], stdout=log, stderr=log,
                                    env={"PATH": "/usr/bin:/bin", "HOME": tmp, "LANG": "C"})
            try:
                for _ in range(100):
                    require(proc.poll() is None, "admin fixture exited")
                    try:
                        if call(ctx["bootstrap"], "GET", "/sys/health")[0] in (200, 501, 503):
                            break
                    except (OSError, http.client.HTTPException):
                        pass
                    time.sleep(.1)
                else:
                    raise ValueError("admin fixture not ready")
                init = check("initialize", "PUT", "/sys/init", data={"secret_shares": 1, "secret_threshold": 1})
                root_token, unseal = init["root_token"], init["keys_base64"][0]
                private.extend([root_token, unseal])
                require(check("unseal", "PUT", "/sys/unseal", data={"key": unseal})["sealed"] is False,
                        "admin fixture unseal failed")
                check("audit_enable", "PUT", "/sys/audit/qe-file", root_token,
                      {"type": "file", "options": {"file_path": str(audit), "log_raw": "false"}})
                def boot(name, method, path, data=None, expected=(200, 204)):
                    return check(name, method, path, root_token, data, expected)
                boot("sandbox_mount", "POST", "/sys/mounts/qe-admin-sandbox",
                     {"type": "kv", "description": "initial-fixture", "options": {"version": "2"}})
                boot("recovery_request_mount", "POST", "/sys/mounts/qe-admin-recovery",
                     {"type": "kv", "description": "fixture-suspension-requests", "options": {"version": "1"}})
                boot("provider_path_mount", "POST", "/sys/mounts/qe-provider",
                     {"type": "kv", "options": {"version": "2"}})
                secret = "fabricated-" + secrets.token_hex(24)
                private.append(secret)
                boot("seed_fabricated_provider_path", "POST", "/" + DATA, {"data": {"fixture": secret}})
                boot("userpass_enable", "POST", "/sys/auth/" + MOUNT, {"type": "userpass"})
                accessor = boot("auth_mount_accessor", "GET", "/sys/auth")["data"][MOUNT + "/"]["accessor"]
                method = boot("totp_method_create", "POST", METHOD,
                              {"method_name": "qe-admin-totp", "issuer": "QuantEdge Fixture",
                               "period": PERIOD, "algorithm": "SHA256", "digits": DIGITS,
                               "key_size": 32, "skew": 0, "max_validation_attempts": 5})["data"]
                method_id = method.get("method_id") or method.get("id")
                uuid.UUID(method_id)
                profile = boot("totp_profile_readback", "GET", METHOD + "/" + method_id)["data"]
                require(profile["algorithm"] == "SHA256" and profile["digits"] == DIGITS
                        and profile["period"] == PERIOD and profile["skew"] == 0,
                        "TOTP method configuration mismatch")
                boot("mount_wide_mfa_enforce", "POST", ENFORCEMENT,
                     {"mfa_method_ids": [method_id], "auth_method_accessors": [accessor]})
                enforced = boot("mfa_enforcement_readback", "GET", ENFORCEMENT)["data"]
                require(enforced["mfa_method_ids"] == [method_id] and accessor in enforced["auth_method_accessors"],
                        "MFA enforcement not bound to entire admin mount")
                entities = {}
                for user in USERS:
                    entity = boot("entity_" + user, "POST", "/identity/entity", {"name": "qe-admin-" + user})["data"]["id"]
                    uuid.UUID(entity)
                    entities[user] = entity
                    alias = boot("alias_" + user, "POST", "/identity/entity-alias",
                                 {"name": user, "canonical_id": entity, "mount_accessor": accessor})["data"]
                    require(alias["canonical_id"] == entity, "alias mismatch")
                require(len(set(entities.values())) == len(USERS), "admin identity collision")
                operator_policy = {"path": {
                    TUNE[1:]: {"capabilities": ["update", "sudo"],
                               "required_parameters": ["description"],
                               "allowed_parameters": {"description": [DESCRIPTION]}},
                    "auth/token/lookup-self": {"capabilities": ["read"]},
                    "auth/token/revoke-self": {"capabilities": ["update"]},
                }}
                operator_entity = "/identity/entity/id/" + entities["operator"]
                recovery_policy = {"path": {
                    TUNE[1:]: {"capabilities": ["read", "sudo"]},
                    # Do not grant generic entity mutation: the previous actual
                    # qualification observed disabled=false accepted despite an
                    # intended boolean constraint. Only a scoped request is allowed.
                    RECOVERY_REQUEST[1:]: {"capabilities": ["create", "update"],
                                          "required_parameters": ["action", "entity_id", "request_id"],
                                          "allowed_parameters": {"action": ["suspend"],
                                                                 "entity_id": [entities["operator"]],
                                                                 "request_id": []}},
                    "auth/token/lookup-self": {"capabilities": ["read"]},
                    "auth/token/revoke-self": {"capabilities": ["update"]},
                }}
                for label, policy in (("operator", operator_policy), ("recovery", recovery_policy)):
                    boot("policy_" + label, "PUT", "/sys/policies/acl/qe-admin-" + label,
                         {"policy": canonical(policy)})
                passwords, factors = {}, {}
                def generate(user):
                    payload = {"method_id": method_id, "entity_id": entities[user]}
                    obj = boot("factor_generate_" + user, "POST", METHOD + "/admin-generate", payload)
                    return enrollment(obj["data"], private)
                for user in USERS:
                    password = secrets.token_urlsafe(32)
                    passwords[user] = password
                    private.append(password)
                    ttl = OPERATOR_TTL if user != "recovery" else RECOVERY_TTL
                    policy = "qe-admin-operator" if user == "unenrolled" else "qe-admin-" + user
                    boot("user_create_" + user, "POST", "/auth/" + MOUNT + "/users/" + user,
                         {"password": password, "token_policies": [policy], "token_no_default_policy": True,
                          "token_type": "service", "token_ttl": str(ttl) + "s",
                          "token_max_ttl": str(ttl) + "s", "token_explicit_max_ttl": str(ttl) + "s",
                          "token_bound_cidrs": ["127.0.0.1/32"]})
                    if user != "unenrolled":
                        factors[user] = generate(user)
                require(factors["operator"] != factors["recovery"], "factor custody collision")
                def tls_denied(name, fn):
                    try:
                        fn()
                    except TLS_FAILURES:
                        rows.append({"case": name, "transport_denied": True})
                    else:
                        raise ValueError("admin TLS unexpectedly accepted")
                tls_denied("password_login_without_client_certificate_denied",
                           lambda: call(client_context(cert), "POST", "/auth/" + MOUNT + "/login/operator",
                                        data={"password": passwords["operator"]}))
                def login(name, user, password=None, expected=(200,)):
                    return check(name, "POST", "/auth/" + MOUNT + "/login/" + user,
                                 data={"password": passwords[user] if password is None else password},
                                 expected=expected, role=user)
                def challenge(name, user):
                    obj = login(name, user)
                    check_no_token(obj)
                    requirement = (obj.get("auth") or {}).get("mfa_requirement") or {}
                    req_id = requirement.get("mfa_request_id")
                    uuid.UUID(req_id)
                    require(method_id in canonical(requirement), "wrong MFA method in login challenge")
                    return req_id
                def validate(name, user, req_id, code, expected=(200,)):
                    codes.append(code)
                    obj = check(name, "POST", "/sys/mfa/validate",
                                data={"mfa_request_id": req_id, "mfa_payload": {method_id: [code]}},
                                expected=expected, role=user)
                    if expected != (200,):
                        check_no_token(obj)
                    return obj
                def session(name, user, code, req_id=None):
                    obj = validate(name, user, req_id or challenge(name + "_password_only", user), code)
                    auth = obj["auth"]
                    ttl = OPERATOR_TTL if user == "operator" else RECOVERY_TTL
                    token = auth["client_token"]
                    require(token and auth["entity_id"] == entities[user] and auth["policies"] == ["qe-admin-" + user]
                            and 0 < auth["lease_duration"] <= ttl, "unexpected MFA session authority")
                    private.append(token)
                    return token, auth["lease_duration"]
                def op(name, user, method_, path, token, data=None, expected=(200, 204)):
                    return check(name, method_, path, token, data, expected, role=user)
                check_no_token(login("wrong_password_denied", "operator", "wrong-" + secrets.token_hex(16), DENIED))
                req = challenge("operator_password_only_no_token", "operator")
                op("unauthenticated_privileged_operation_denied", "operator", "POST", TUNE, None,
                   {"description": DESCRIPTION}, (403,))
                current, counter = current_code(factors["operator"])
                other = totp(factors["recovery"], counter)
                require(other != current, "fixture factor collision")
                validate("other_administrator_factor_denied", "operator", req, other, DENIED)
                req = challenge("expired_code_password_challenge", "operator")
                stale = totp(factors["operator"], counter - 2)
                require(stale != current, "fixture stale code collision")
                validate("expired_totp_denied", "operator", req, stale, DENIED)
                missing = login("unenrolled_password_no_token", "unenrolled", expected=(200, 400, 403))
                check_no_token(missing)
                missing_requirement = (missing.get("auth") or {}).get("mfa_requirement") or {}
                if missing_requirement.get("mfa_request_id"):
                    validate("unenrolled_factor_denied", "unenrolled",
                             missing_requirement["mfa_request_id"], current, DENIED)
                req = challenge("operator_valid_password_challenge", "operator")
                code, counter = current_code(factors["operator"])
                token, ttl = session("operator_mfa_valid", "operator", code, req)
                validate("consumed_challenge_replay_denied", "operator", req, code, DENIED)
                req2 = challenge("new_challenge_same_totp", "operator")
                require(int(time.time() // PERIOD) == counter, "replay not tested within same TOTP window")
                validate("same_totp_new_challenge_replay_denied", "operator", req2, code, DENIED)
                op("operator_scoped_privileged_tune", "operator", "POST", TUNE, token,
                   {"description": DESCRIPTION})
                mounts = boot("privileged_update_readback", "GET", "/sys/mounts")["data"]
                require(mounts["qe-admin-sandbox/"]["description"] == DESCRIPTION, "privileged operation not committed")
                for name, method_, path, payload in (
                    ("operator_wrong_parameter_value", "POST", TUNE, {"description": "not-authorized"}),
                    ("operator_missing_required_parameter", "POST", TUNE, {}),
                    ("operator_extra_parameter_denied", "POST", TUNE,
                     {"description": DESCRIPTION, "audit_non_hmac_request_keys": ["password"]}),
                    ("operator_other_mount_denied", "POST", "/sys/mounts/qe-provider/tune", {"description": DESCRIPTION}),
                    ("operator_provider_secret_denied", "GET", "/" + DATA, None),
                    ("operator_policy_escalation_denied", "PUT", "/sys/policies/acl/qe-admin-operator",
                     {"policy": 'path "*" { capabilities = ["sudo","read","update"] }'}),
                    ("operator_token_creation_denied", "POST", "/auth/token/create", {"policies": ["root"]}),
                    ("operator_mfa_enforcement_remove_denied", "DELETE", ENFORCEMENT, None),
                    ("operator_self_factor_reset_denied", "POST", METHOD + "/admin-destroy",
                     {"method_id": method_id, "entity_id": entities["operator"]}),
                    ("operator_self_renew_denied", "POST", "/auth/token/renew-self", {"increment": "90s"}),
                    ("operator_audit_disable_denied", "DELETE", "/sys/audit/qe-file", None),
                ):
                    op(name, "operator", method_, path, token, payload, (403,))
                readback = op("operator_session_lookup", "operator", "GET", "/auth/token/lookup-self", token)["data"]
                require(0 < readback["ttl"] <= OPERATOR_TTL, "operator session lifetime out of bounds")
                time.sleep(ttl + 1)
                op("operator_ttl_expired_denied", "operator", "GET", "/auth/token/lookup-self", token, expected=(403,))
                rcode, _ = current_code(factors["recovery"])
                recovery, _ = session("recovery_officer_mfa_valid", "recovery", rcode)
                op("recovery_can_read_sandbox_tune", "recovery", "GET", TUNE, recovery)
                op("recovery_cannot_execute_operator_privilege", "recovery", "POST", TUNE, recovery,
                   {"description": DESCRIPTION}, (403,))
                op("recovery_cannot_reset_operator_factor", "recovery", "POST", METHOD + "/admin-generate", recovery,
                   {"method_id": method_id, "entity_id": entities["operator"]}, (403,))
                op("recovery_cannot_disable_own_identity", "recovery", "POST",
                   "/identity/entity/id/" + entities["recovery"], recovery, {"disabled": True}, (403,))
                op("recovery_cannot_reenable_operator", "recovery", "POST", operator_entity, recovery,
                   {"disabled": False}, (403,))
                op("recovery_cannot_add_operator_policy", "recovery", "POST", operator_entity, recovery,
                   {"disabled": True, "policies": ["root"]}, (403,))
                code, _ = current_code(factors["operator"], after=counter)
                lost, _ = session("operator_second_mfa_session", "operator", code)
                op("operator_second_session_live", "operator", "GET", "/auth/token/lookup-self", lost)
                nonce = secrets.token_hex(16)
                suspension = {"action": "suspend", "entity_id": entities["operator"], "request_id": nonce}
                op("recovery_direct_suspend_denied", "recovery", "POST", operator_entity, recovery,
                   {"disabled": True}, (403,))
                op("operator_cannot_submit_recovery_request", "operator", "POST", RECOVERY_REQUEST, lost,
                   suspension, (403,))
                op("recovery_other_action_denied", "recovery", "POST", RECOVERY_REQUEST, recovery,
                   {**suspension, "action": "reenable"}, (403,))
                op("recovery_other_entity_denied", "recovery", "POST", RECOVERY_REQUEST, recovery,
                   {**suspension, "entity_id": entities["recovery"]}, (403,))
                op("recovery_missing_nonce_denied", "recovery", "POST", RECOVERY_REQUEST, recovery,
                   {"action": "suspend", "entity_id": entities["operator"]}, (403,))
                op("recovery_other_request_path_denied", "recovery", "POST",
                   "/qe-admin-recovery/other", recovery, suspension, (403,))
                op("recovery_submits_scoped_suspension_request", "recovery", "POST", RECOVERY_REQUEST,
                   recovery, suspension)
                queued = boot("custody_read_suspension_request", "GET", RECOVERY_REQUEST)["data"]
                require(queued == suspension, "unapproved recovery request")
                # Submission alone has no authority to mutate identity state.
                op("operator_live_before_separate_custody_action", "operator", "GET",
                   "/auth/token/lookup-self", lost)
                boot("custody_approved_operator_suspend", "POST", operator_entity, {"disabled": True})
                boot("custody_consume_suspension_request", "DELETE", RECOVERY_REQUEST)
                boot("consumed_request_absent", "GET", RECOVERY_REQUEST, expected=(404,))
                require(boot("operator_suspension_readback", "GET", operator_entity)["data"]["disabled"] is True,
                        "operator was not suspended")
                op("suspended_operator_token_denied", "operator", "POST", TUNE, lost,
                   {"description": DESCRIPTION}, (403,))
                # Root is sealed out of the daily administrator policy, but
                # bootstrap root is a trusted recovery fixture authority.
                boot("recovery_explicitly_revoke_lost_session", "POST", "/auth/token/revoke", {"token": lost})
                boot("recovery_destroy_lost_factor", "POST", METHOD + "/admin-destroy",
                     {"method_id": method_id, "entity_id": entities["operator"]})
                old_factor = factors["operator"]
                factors["operator"] = generate("operator")
                require(old_factor != factors["operator"], "recovery reused lost factor")
                boot("recovery_reenable_operator_after_factor_replacement", "POST", operator_entity, {"disabled": False})
                require(boot("recovery_enforcement_still_active", "GET", ENFORCEMENT)["data"]["mfa_method_ids"] == [method_id],
                        "recovery removed mandatory MFA")
                op("old_session_remains_revoked_after_reenable", "operator", "GET", "/auth/token/lookup-self",
                   lost, expected=(403,))
                req = challenge("recovered_operator_password_only_denied", "operator")
                new_code, counter = current_code(factors["operator"])
                old_code = totp(old_factor, counter)
                require(old_code != new_code, "recovery code collision")
                validate("lost_factor_denied_after_replacement", "operator", req, old_code, DENIED)
                new_code, _ = current_code(factors["operator"])
                restored, _ = session("recovered_operator_new_factor_valid", "operator", new_code)
                op("recovered_operator_scoped_privilege", "operator", "POST", TUNE, restored, {"description": DESCRIPTION})
                op("operator_logout_revokes_session", "operator", "POST", "/auth/token/revoke-self", restored)
                op("operator_logged_out_session_denied", "operator", "GET", "/auth/token/lookup-self",
                   restored, expected=(403,))
                boot("revoke_recovery_officer_session", "POST", "/auth/token/revoke", {"token": recovery})
                op("revoked_recovery_session_denied", "recovery", "GET", TUNE, recovery, expected=(403,))
                boot("bootstrap_root_revoke", "POST", "/auth/token/revoke-self")
                check("revoked_bootstrap_root_denied", "GET", "/sys/mounts", root_token, expected=(403,))
                require(audit.is_file() and 0 < audit.stat().st_size <= 16 * LIMIT, "bounded MFA audit required")
                raw = audit.read_bytes()
                require(all(x.encode() not in raw for x in private), "plaintext administrative credential in audit")
                require(all(json.dumps(x).encode() not in raw for x in codes), "plaintext one-time code in audit")
                events = [json.loads(line) for line in raw.splitlines()]
                require({"request", "response"} <= {e["type"] for e in events}, "administrative audit incomplete")
                result = {"classification": "PHASE21_ACTUAL_ADMIN_MFA_ISOLATED_FIXTURE_ONLY",
                          "candidate_commit": commit, "case_count": len(rows), "cases": rows,
                          "mfa_method": "NATIVE_OPENBAO_USERPASS_TOTP_SHA256_8_DIGIT",
                          "mandatory_admin_mtls": True, "mount_wide_mfa_enforcement": True,
                          "named_separate_admin_entities": 2, "unenrolled_admin_denied": True,
                          "password_only_never_issued_token": True, "same_counter_and_challenge_replay_denied": True,
                          "expired_totp_denied": True, "privileged_parameter_scope_enforced": True,
                          "operator_session_ttl_seconds": OPERATOR_TTL, "operator_expiry_and_logout": True,
                          "recovery_officer_scoped_suspension_request_only": True,
                          "bootstrap_custody_required_for_identity_mutation": True,
                          "direct_recovery_entity_mutation_denied": True,
                          "prior_boolean_constraint_failure": "889d9f78b231092c641dd0a7de42375a5e0dbcc9", "lost_session_revoked_before_factor_replacement": True,
                          "old_factor_and_old_token_denied_after_recovery": True,
                          "bootstrap_root_revoked": True, "audit_event_count": len(events),
                          "audit_plaintext_admin_credentials_found": False,
                          "independent_human_dual_approval": "NOT_ESTABLISHED",
                          "production_root_recovery_quorum": "NOT_ESTABLISHED",
                          "admin_cert_bound_to_named_user": "NOT_ESTABLISHED",
                          "production_rate_limit_and_phishing_resistant_mfa": "NOT_ESTABLISHED",
                          "production_identity": "NOT_ESTABLISHED", "independent_D7": "BLOCKED",
                          "actual_provider_credential_loaded": False, "provider_connected": False, **AUTHORITY}
                return dict(result, sha256=digest(result))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
