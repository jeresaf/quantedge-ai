"""Actual disposable certificate lifecycle tests on the Phase 21 mTLS broker.

The CA databases and private keys exist only inside the isolated fixture.
The operator performs explicit staged rotation; there is no production issuer,
automatic renewal scheduler, privileged rotation API, or external CRL fetch.
"""
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import ssl
import time

from deployment.phase21_openbao_fixture import call
from deployment.phase21_transport_identity import client_context, front_request
from deployment.phase21_workload_identity import openssl
from quantedge.phase20_register import require
from quantedge.phase21_identity import DATA, META

def timestamp(dt):
    return dt.strftime("%Y%m%d%H%M%SZ")

class FixtureCA:
    def __init__(self, root, ca, key, first_serial):
        self.root = root
        root.mkdir(mode=0o700)
        (root / "issued").mkdir(mode=0o700)
        (root / "index.txt").write_text("")
        (root / "index.txt.attr").write_text("unique_subject = no\n")
        (root / "serial").write_text(first_serial + "\n")
        (root / "crlnumber").write_text("1000\n")
        self.ca = ca
        self.config = root / "issuer.cnf"
        self.config.write_text(
            "[ca]\ndefault_ca=fixture\n[fixture]\n"
            f"database={root / 'index.txt'}\nnew_certs_dir={root / 'issued'}\n"
            f"serial={root / 'serial'}\ncrlnumber={root / 'crlnumber'}\n"
            f"certificate={ca}\nprivate_key={key}\n"
            "default_md=sha256\ndefault_days=1\ndefault_crl_days=1\n"
            "unique_subject=no\npolicy=fixture_policy\nx509_extensions=client_ext\n"
            "[fixture_policy]\ncommonName=supplied\n"
            "[client_ext]\nbasicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
        )
        self.config.chmod(0o600)

    def issue(self, label, role, start, end, server_cert):
        require(start < end and role in ("gateway", "custodian", "auditor"),
                "invalid fixture issuance")
        cert = self.root / (label + ".pem")
        key = self.root / (label + ".key")
        csr = self.root / (label + ".csr")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + role,
                "-keyout", key, "-out", csr)
        key.chmod(0o600)
        openssl("ca", "-batch", "-config", self.config, "-notext", "-in", csr, "-out", cert,
                "-startdate", timestamp(start), "-enddate", timestamp(end))
        # Ensure freshly signed leaf actually has the key presented to the listener.
        ctx = client_context(server_cert)
        ctx.load_cert_chain(str(cert), str(key))
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        return ctx, cert, pin

    def revoke(self, leaf):
        # Existing fixture leaves were signed directly before the CA database
        # was initialized. Importing a revoked entry records its actual serial.
        openssl("ca", "-batch", "-config", self.config, "-revoke", leaf, "-crl_reason", "keyCompromise")
        crl = self.root / "revocations.pem"
        openssl("ca", "-batch", "-config", self.config, "-gencrl", "-out", crl)
        openssl("crl", "-in", crl, "-CAfile", self.ca, "-verify", "-noout")
        return crl

def crl_context(server_cert, server_key, ca, crl, bundle):
    # Build a new trust context completely before activation; no fallback to
    # certificate-only TLS validation if a required CRL cannot be loaded.
    raw = ca.read_bytes() + crl.read_bytes()
    require(0 < len(raw) <= 128 * 1024, "bounded signed trust bundle required")
    bundle.write_bytes(raw)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(server_cert), str(server_key))
    ctx.load_verify_locations(cafile=str(bundle))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    require(ctx.cert_store_stats()["crl"] == 1, "required CRL not loaded")
    return ctx

def exercise(root, broker, front_cert, front_key, front_ca, back_cert, back_ca,
             front_ids, back_ids, tokens, admin, upstream, tls_denied, private, rows, expected, c6=None):
    work = root / "certificate-lifecycle"
    work.mkdir(mode=0o700)
    front_issuer = FixtureCA(work / "front-issuer", front_ca, front_ca.parent / "ca.key", "1000")
    back_issuer = FixtureCA(work / "backend-issuer", back_ca, back_ca.parent / "ca.key", "2000")
    now = datetime.now(timezone.utc)
    valid_start, valid_end = now - timedelta(minutes=1), now + timedelta(hours=6)
    expired_start, expired_end = now - timedelta(hours=2), now - timedelta(hours=1)
    future_start, future_end = now + timedelta(minutes=15), now + timedelta(hours=1)
    old_front, old_back = front_ids["gateway"], back_ids["gateway"]
    old_token = tokens["gateway"]
    new_front = front_issuer.issue("gateway-replacement", "gateway", valid_start, valid_end, front_cert)
    new_back = back_issuer.issue("gateway-replacement", "gateway", valid_start, valid_end, back_cert)
    require(old_front[2] != new_front[2] and old_back[2] != new_back[2],
            "replacement leaf reused fingerprint")
    def front(name, context, status=200, method="GET", path="/" + DATA, want=None):
        got, body = front_request(context, method, path)
        require(got == status, "unexpected lifecycle front status in " + name + ": " + str(got))
        if want is not None:
            require(body == want, "lifecycle front state mismatch")
        require(all(token not in str(body) for token in tokens.values()), "credential disclosure")
        rows.append({"case": name, "http_status": got})
        return body
    def login(name, context, role, expected=(200,)):
        return upstream(name, "POST", "/auth/cert/login", data={"name": role},
                        expected=expected, ctx=context)
    front("new_same_cn_front_unenrolled_denied", new_front[0], 403, want={"error": "denied"})
    login("new_same_cn_backend_unenrolled_denied", new_back[0], "qe-gateway", (400, 403))
    # Pin overlap is deliberate and limited to the staging window. Both
    # certificates map to precisely the same role, never a caller header.
    broker.pins[new_front[2]] = "gateway"
    front("overlap_old_front_allowed", old_front[0], want=expected)
    front("overlap_replacement_front_allowed", new_front[0], want=expected)
    front("replacement_front_other_role_denied", new_front[0], 403,
          path="/" + META, want={"error": "denied"})
    upstream("backend_replacement_role_enroll", "POST", "/auth/cert/certs/qe-gateway-next", admin,
             {"certificate": new_back[1].read_text(), "allowed_common_names": ["gateway"],
              "token_policies": ["qe-gateway"], "token_no_default_policy": True,
              "token_ttl": "300s", "token_max_ttl": "300s", "token_explicit_max_ttl": "300s",
              "token_type": "service", "token_bound_cidrs": ["127.0.0.1/32"]})
    auth = login("backend_replacement_login", new_back[0], "qe-gateway-next")["auth"]
    new_token = auth["client_token"]
    private.append(new_token)
    require(new_token != old_token and auth["policies"] == ["qe-gateway"]
            and 0 < auth["lease_duration"] <= 300, "replacement token privilege mismatch")
    login("old_leaf_cannot_login_as_replacement", old_back[0], "qe-gateway-next", (400, 403))
    login("replacement_leaf_cannot_login_as_old", new_back[0], "qe-gateway", (400, 403))
    upstream("replacement_token_wrong_path_denied", "GET", "/" + META, new_token,
             expected=(403,), ctx=new_back[0])
    state = upstream("replacement_token_reads_existing_version", "GET", "/" + DATA, new_token,
                     ctx=new_back[0])["data"]
    require(state["data"] == {"fixture": expected["fixture"]}
            and state["metadata"]["version"] == expected["version"], "replacement backend data mismatch")
    # Inject dates at issuance, not by changing the OS or service clock.
    for label, start, end in (("expired", expired_start, expired_end),
                              ("not_yet_valid", future_start, future_end)):
        invalid_front = front_issuer.issue(label, "gateway", start, end, front_cert)
        invalid_back = back_issuer.issue(label, "gateway", start, end, back_cert)
        # Even an accidentally installed leaf pin cannot bypass TLS validity.
        broker.pins[invalid_front[2]] = "gateway"
        try:
            tls_denied("front_" + label + "_even_if_pinned", lambda: front_request(invalid_front[0], "GET", "/" + DATA))
            tls_denied("backend_" + label + "_transport_denied",
                       lambda: call(invalid_back[0], "POST", "/auth/cert/login", data={"name": "qe-gateway-next"}))
        finally:
            del broker.pins[invalid_front[2]]
    # Exercise an actual validity transition using the runner clock. The
    # certificate is usable before expiry and denied on a fresh TLS context
    # after expiry while its leaf pin is still installed.
    short_start = datetime.now(timezone.utc) - timedelta(minutes=1)
    short_end = datetime.now(timezone.utc) + timedelta(seconds=15)
    short = front_issuer.issue("short-lived", "gateway", short_start, short_end, front_cert)
    broker.pins[short[2]] = "gateway"
    try:
        front("short_lived_certificate_valid_before_expiry", short[0], want=expected)
        remaining = (short_end - datetime.now(timezone.utc)).total_seconds()
        require(0 < remaining <= 15, "short certificate expired prematurely")
        time.sleep(remaining + 1.1)
        fresh = client_context(front_cert)
        fresh.load_cert_chain(str(short[1]), str(short[1].with_suffix(".key")))
        tls_denied("same_short_lived_leaf_denied_after_actual_expiry",
                   lambda: front_request(fresh, "GET", "/" + DATA))
    finally:
        del broker.pins[short[2]]
    del broker.pins[old_front[2]]
    front("retired_front_pin_denied_before_crl", old_front[0], 403, want={"error": "denied"})
    front("replacement_front_still_allowed_after_pin_retirement", new_front[0], want=expected)
    # Sign and apply the old leaf CRLs at each trust boundary.
    front_crl = front_issuer.revoke(old_front[1])
    back_crl = back_issuer.revoke(old_back[1])
    bundle = work / "front-trust.pem"
    broker.tls = crl_context(front_cert, front_key, front_ca, front_crl, bundle)
    broker.pins[old_front[2]] = "gateway"
    try:
        tls_denied("revoked_front_denied_even_if_reintroduced_pin",
                   lambda: front_request(old_front[0], "GET", "/" + DATA))
    finally:
        del broker.pins[old_front[2]]
    front("valid_replacement_survives_front_crl", new_front[0], want=expected)
    front("unrelated_auditor_survives_front_crl", front_ids["auditor"][0], path="/" + META,
          want={"version": expected["version"]})
    upstream("backend_signed_crl_upload", "POST", "/auth/cert/crls/qe-fixture-backend", admin,
             {"crl": back_crl.read_text()})
    crl = upstream("backend_crl_readback", "GET", "/auth/cert/crls/qe-fixture-backend", admin)["data"]
    require("1" in crl["serials"], "old gateway serial missing in OpenBao CRL")
    login("backend_revoked_leaf_login_denied_before_role_removal", old_back[0], "qe-gateway", (400, 403))
    # Existing tokens are separate credentials. Demonstrate observed native
    # bearer behavior instead of implying certificate revocation revokes them.
    state = upstream("old_token_still_usable_before_explicit_revoke", "GET", "/" + DATA,
                     old_token, ctx=new_back[0])["data"]
    require(state["data"] == {"fixture": expected["fixture"]}, "native token observation mismatch")
    upstream("old_backend_role_remove", "DELETE", "/auth/cert/certs/qe-gateway", admin)
    login("old_backend_login_denied_after_role_remove", old_back[0], "qe-gateway", (400, 403))
    upstream("old_backend_token_explicit_revoke", "POST", "/auth/token/revoke", admin,
             {"token": old_token})
    upstream("old_token_replay_denied_with_replacement_cert", "GET", "/" + DATA,
             old_token, expected=(403,), ctx=new_back[0])
    upstream("old_token_replay_denied_with_other_trusted_cert", "GET", "/" + DATA,
             old_token, expected=(403,), ctx=back_ids["auditor"][0])
    # The broker's intentionally still-old upstream identity must fail closed
    # until both the certificate and new least-privilege bearer are installed.
    front("broker_old_token_denied_during_cutover", new_front[0], 403,
          want={"error": "upstream denied"})
    broker.upstream["gateway"] = (new_back[0], new_token)
    tokens["gateway"] = new_token
    front_ids["gateway"] = new_front
    back_ids["gateway"] = new_back
    front("broker_replacement_cutover_same_version", new_front[0], want=expected)
    front("replacement_wrong_role_denied_after_complete_cutover", new_front[0], 403, path="/" + META,
          want={"error": "denied"})
    tls_denied("old_front_tls_denied_after_cutover", lambda: front_request(old_front[0], "GET", "/" + DATA))
    from deployment.phase21c3_openbao import exercise as exercise_c3
    live_rotation = exercise_c3(work, broker, front_cert, front_key, front_ca, back_cert,
                                front_issuer, back_issuer, front_ids, back_ids, tokens,
                                admin, private, expected, crl_context)
    additional = {}
    if c6 is not None:
        from deployment.phase21c6_openbao import exercise as exercise_c6
        additional["audited_native_rotation_qualification"] = exercise_c6(
            root, work, broker, front_cert, front_key, front_ca, back_cert,
            front_issuer, back_issuer, front_ids, back_ids, tokens, admin,
            private, expected, crl_context, c6)
    return {"classification": "ISOLATED_REAL_CERTIFICATE_LIFECYCLE_ONLY",
            "live_rotation_qualification": live_rotation, **additional,
            "fresh_leaf_keypairs_and_distinct_serials": True,
            "staged_front_overlap_and_cutover": True,
            "expired_and_not_yet_valid_front_and_backend_certificates_denied": True,
            "actual_short_lived_front_certificate_expiry_transition": True,
            "signed_front_crl_enforced_during_tls": True,
            "backend_crl_enforced_at_login": True,
            "existing_backend_bearer_survived_certificate_revocation_observed": True,
            "explicit_old_token_revocation_and_cross_role_replay_denial": True,
            "broker_fail_closed_during_token_cutover": True,
            "unchanged_fixture_secret_version": True,
            "automatic_renewal_scheduler": "NOT_ESTABLISHED",
            "production_CA_custody_crl_freshness_ocsp": "NOT_ESTABLISHED",
            "distinct_uid_rotation_reload": "NOT_TESTED",
            "production_identity": "NOT_ESTABLISHED",
            "provider_side_revocation": "NOT_TESTED"}

