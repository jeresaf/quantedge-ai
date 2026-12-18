"""Real OpenBao native credential cutover under the distinct-UID audited gate.

Runs only with a trusted disposable fixture supervisor. Broker and OpenBao
share the producer UID; isolated sink and witness keys belong to other UIDs.
Only synthetic KV data, no remote endpoint, no provider credentials.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import os
from pathlib import Path
import ssl
import subprocess
import sys

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_gate as g
from deployment import phase21c5_events as events
from deployment import phase21c4_audit as audit
from deployment.phase21b_renewal import openssl, atomic
DATA="/qe-provider/data/openai"
META="/qe-provider/metadata/openai"
TLS_FAILURES=(ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected)

def token_digest(token): return b.sha(token.encode("ascii"))
from deployment.phase21c5_gate import AuditGate

require = b.require
MODULE = "deployment.phase21c6_openbao"
CASES = (
    ("initial_native_token_lookup", (200,)), ("missing_signed_genesis_denied", (503,)),
    ("signed_genesis_native_read", (200,)), ("active_witness_outage_read_denied", (503,)),
    ("active_witness_outage_write_denied", (503,)), ("witness_restart_same_native_version", (200,)),
    ("active_sink_timeout_denied", (503,)), ("sink_resume_same_native_version", (200,)),
    ("not_due_no_audit_event", "pass"), ("abrupt_lock_before_intent", "pass"),
    ("locked_old_native_read_denied", (503,)), ("partial_intent_abrupt_exit", "pass"),
    ("partial_intent_native_read_denied", (503,)), ("intent_reconciled_exact_once", "pass"),
    ("replacement_unenrolled_denied", (400,403)), ("replacement_role_enroll", (200,204)),
    ("replacement_native_login", (200,)), ("issued_replacement_denied", (503,)),
    ("signed_front_backend_crls_verified", "pass"), ("backend_crl_upload", (200,204)),
    ("backend_crl_serial_readback", (200,)), ("retired_backend_login_denied", (400,403)),
    ("old_bearer_survives_crl_before_revoke", (200,)), ("retired_role_delete", (200,204)),
    ("native_token_explicit_revoke", (200,204)), ("retired_token_replay_replacement_cert_denied", (403,)),
    ("retired_token_replay_other_cert_denied", (403,)), ("replacement_native_wrong_path_denied", (403,)),
    ("replacement_native_same_version", (200,)), ("validated_replacement_denied", (503,)),
    ("activation_witness_outage_denied", "pass"), ("activation_outage_no_install", (503,)),
    ("activation_witness_commit_abrupt_exit", "pass"), ("committed_audit_no_activation", (503,)),
    ("install_before_active_interruption", "pass"), ("installed_replacement_still_denied", (503,)),
    ("explicit_forward_recovery_exact_once", "pass"), ("replacement_broker_native_read", (200,)),
    ("retired_front_tls_denied", "transport_denied"), ("retired_token_replay_after_recovery_denied", (403,)),
    ("runtime_token_binding_mismatch_denied", (503,)), ("runtime_binding_restored_native_read", (200,)),
    ("replacement_wrong_role_denied", (403,)), ("unrelated_auditor_survives", (200,)),
    ("final_native_lookup", (200,)), ("final_fixture_unchanged", (200,)),
)
FAULTS = ("stop-witness","start-witness","pause-sink-a","resume-sink-a","stop-witness","start-witness")
SOURCES = (
    "deployment/phase21b_boundary.py","deployment/phase21b_renewal.py","deployment/phase21b_operations.py",
    "deployment/phase21c3_gate.py","deployment/phase21c3_openbao.py","deployment/phase21c3_evidence.py",
    "deployment/phase21c4_audit.py","deployment/phase21c4_qualification.py","deployment/phase21c4_transfer.py",
    "deployment/phase21c5_events.py","deployment/phase21c5_gate.py","deployment/phase21c6_openbao.py",
    "deployment/phase21c6_hosted.py","deployment/phase21_transport_identity.py","deployment/phase21_certificate_lifecycle.py",
    "deployment/phase21_openbao_fixture.py","deployment/phase21_workload_identity.py","deployment/phase21_process_isolation.py",
)


def source_hashes():
    root=Path(__file__).resolve().parents[1]
    return {p:b.sha((root/p).read_bytes()) for p in SOURCES}


def leaf_pin(path):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(path).read_text())).hexdigest()


class RuntimeBinding:
    """Bind trusted installed context objects, actual bearer and signed CRL bytes."""
    def __init__(self, broker, front, back, tls, crl):
        self.broker=broker
        self.front=front
        self.back=back
        self.tls=tls
        self.crl=Path(crl)

    def __call__(self, active):
        ctx, token = self.broker.upstream["gateway"]
        return (self.broker.tls is self.tls and ctx is self.back[0] and
                self.front[2]==active["front_pin"]==leaf_pin(self.front[1]) and
                self.back[2]==active["backend_pin"]==leaf_pin(self.back[1]) and
                token_digest(token)==active["token_digest"] and
                b.sha(o.regular(self.crl,128*1024))==active["crl_digest"] and
                {p for p,r in self.broker.pins.items() if r=="gateway"}=={active["front_pin"]})


def child(gate, stage):
    # No token/cert data is passed to helper. Only private fixture paths and
    # public trust pin. The parent owns all native credentials and contexts.
    r=subprocess.run([sys.executable,"-B","-m",MODULE,"interrupt",str(gate.root),
                      str(gate.audit_root),gate.trust_pin,stage],
                     capture_output=True,timeout=25)
    require(r.returncode==97,"actual abrupt C6 journal helper exit not observed")


def interrupt(gate_path, audit_root, trust_pin, stage):
    gate=AuditGate(gate_path,audit_root,True,trust_pin)
    if stage=="lock":
        gate.begin_due(86400,"after-lock")
    elif stage=="intent":
        gate.recover_intent("after-first")
    elif stage=="activation":
        def denied(_):
            raise RuntimeError("child must never install")
        gate.activate(denied,"after-witness")
    raise ValueError("C6 helper did not interrupt")


def receipt(commit, rows, initial, replacement, trust_pin, checkpoint_pin):
    return b.seal({"classification":"PHASE21C6_DISTINCT_UID_AUDITED_NATIVE_OPENBAO_FIXTURE_ONLY",
                   "candidate_commit":commit,"cases":rows,"case_count":len(rows),"source_sha256":source_hashes(),
                   "initial_binding_sha256":initial,"replacement_binding_sha256":replacement,
                   "trust_pin":trust_pin,"checkpoint_pin":checkpoint_pin,"actual_openbao_native_token_revocation":True,
                   "actual_tls13_mtls":True,"actual_signed_front_backend_crls":True,
                   "actual_audit_sink_and_witness_distinct_uid":True,"broker_and_openbao_same_uid":True,
                   "actual_abrupt_journal_child_exits":3,"in_process_install_interruption":True,
                   "signed_rotation_events":3,"signed_rotation_records":6,
                   "native_store_version_unchanged":True,"actual_cross_host_transfer":False,
                   "independent_admin_or_hardware_custody":False,"actual_c1_c2_vm_acceptance":False,
                   "production_audit_integration":False,"independent_execution_attestation":False,**b.AUTHORITY})


def verify_nested(report,commit):
    b.candidate(commit)
    require(type(report) is dict,"C6 report object")
    rows=report.get("cases")
    require(type(rows) is list and len(rows)==len(CASES),"C6 case inventory")
    for row,(name,want) in zip(rows,CASES):
        require(type(row) is dict,"C6 case object")
        if isinstance(want,tuple):
            require(type(row.get("http_status")) is int and row["http_status"] in want,"C6 status mismatch: "+name)
            expected={"case":name,"http_status":row["http_status"]}
        else:
            expected={"case":name,want:True}
        require(b.canonical(row)==b.canonical(expected),"C6 case mismatch: "+name)
    pins=[report[k] for k in ("initial_binding_sha256","replacement_binding_sha256","trust_pin","checkpoint_pin")]
    require(all(g.pin(p) and p!=o.ZERO for p in pins) and pins[0]!=pins[1],"C6 binding or pin invalid")
    require(b.canonical(report)==b.canonical(receipt(commit,rows,*pins)),"C6 report or source mismatch")
    return report


def exercise(root,work,broker,front_cert,front_key,front_ca,back_cert,front_issuer,back_issuer,
             front_ids,back_ids,tokens,admin,private,expected,crl_context,supervisor):
    from deployment.phase21_openbao_fixture import call
    from deployment.phase21c3_openbao import expiry
    from deployment.phase21_transport_identity import front_request
    from deployment.phase21_process_isolation import identity
    audit_root=supervisor.root
    trust_pin=supervisor.trust_pin
    identity(os.getpid(),audit.UIDS["producer"])
    rows=[]
    ctx_admin=back_ids["unregistered"][0]
    old_front,old_back,old_token=front_ids["gateway"],back_ids["gateway"],tokens["gateway"]
    old_crl=front_issuer.root/"revocations.pem"
    # A stable copy pins the currently installed CRL; the CA's mutable CRL
    # output is overwritten later while the gate remains closed.
    initial_crl=work/"c6-initial.crl"
    atomic(initial_crl,old_crl.read_bytes())
    def check(name,ok=True):
        require(ok,"C6 check failed: "+name)
        rows.append({"case":name,"pass":True})
    def api(name,method,path,token=None,data=None,ctx=ctx_admin,want=(200,204)):
        status,obj=call(ctx,method,path,token,data)
        require(status in want,"C6 native status: "+name+" "+str(status))
        rows.append({"case":name,"http_status":status})
        return obj
    def front(name,context,want=200,path=DATA,body=None,method="GET",payload=None,no_forward=False):
        sizes=[(root/n).stat().st_size for n in ("audit.jsonl","audit-secondary.jsonl")]
        status,obj=front_request(context,method,path,body=payload)
        require(status==want,"C6 broker status: "+name+" "+str(status))
        if body is not None:
            require(obj==body,"C6 broker response mismatch: "+name)
        require(all(t not in str(obj) for t in tokens.values()),"C6 token disclosure")
        if no_forward:
            require(sizes==[(root/n).stat().st_size for n in ("audit.jsonl","audit-secondary.jsonl")],
                    "denied broker request reached native audit path")
            require(broker.decisions[-1]=={"role":"unknown","action":"rotation_locked","status":503,"outcome_persisted":True},
                    "denial did not come from gate")
        rows.append({"case":name,"http_status":status})
        return obj
    def deny(name,context,path=DATA,method="GET",payload=None):
        return front(name,context,503,path,{"error":"rotation unavailable"},method,payload,True)
    def checkpoint():
        return audit.rpc(audit_root,"witness",{"op":"read"},True)
    def lookup(name,token):
        data=api(name,"POST","/auth/token/lookup",admin,{"token":token},want=(200,))["data"]
        require(type(data["ttl"]) is int and 0<data["ttl"]<=300 and data["policies"]==["qe-gateway"],
                "native token TTL or policies")
        return data["ttl"]
    def binding(front,back,token,crl,ttl_deadline):
        return {"front_pin":front[2],"backend_pin":back[2],"token_digest":token_digest(token),
                "crl_digest":b.sha(crl.read_bytes()),"cert_expires":min(expiry("cert",front[1]),expiry("cert",back[1])),
                "crl_expires":expiry("crl",crl),"token_expires":ttl_deadline}
    begin=g.clock()
    ttl=lookup("initial_native_token_lookup",old_token)
    initial=binding(old_front,old_back,old_token,initial_crl,begin+ttl)
    prior=broker.rotation_gate.snapshot()
    require(prior["generation"]==2 and prior["phase"]=="ACTIVE" and
            all(prior["active"][k]==initial[k] for k in g.KEYS),"C3 installed native binding mismatch")
    path=work/"c6-audited-gate"
    g.Gate.create(path,initial)
    gate=AuditGate(path,audit_root,True,trust_pin)
    broker.rotation_binding=dict(initial)
    broker.rotation_material_matches=RuntimeBinding(broker,old_front,old_back,broker.tls,initial_crl)
    broker.rotation_gate=gate
    deny("missing_signed_genesis_denied",old_front[0])
    cp1=gate.genesis()
    require(cp1["count"]==1,"genesis count")
    front("signed_genesis_native_read",old_front[0],body=expected)
    supervisor.fault("stop-witness")
    try:
        deny("active_witness_outage_read_denied",old_front[0])
        import secrets
        attempted="fabricated-"+secrets.token_hex(24)
        private.append(attempted)
        deny("active_witness_outage_write_denied",front_ids["custodian"][0],method="POST",
             payload={"cas":expected["version"],"fixture":attempted})
    finally:
        supervisor.fault("start-witness")
    front("witness_restart_same_native_version",old_front[0],body=expected)
    supervisor.fault("pause-sink-a")
    try:
        deny("active_sink_timeout_denied",old_front[0])
    finally:
        supervisor.fault("resume-sink-a")
    front("sink_resume_same_native_version",old_front[0],body=expected)
    check("not_due_no_audit_event",not gate.begin_due(0) and checkpoint()==cp1)
    child(gate,"lock")
    check("abrupt_lock_before_intent",gate.snapshot()["phase"]=="LOCKED" and checkpoint()==cp1)
    deny("locked_old_native_read_denied",old_front[0])
    child(gate,"intent")
    check("partial_intent_abrupt_exit",checkpoint()==cp1 and gate.producer.state()["pending"] is not None)
    deny("partial_intent_native_read_denied",old_front[0])
    cp2=gate.recover_intent()
    check("intent_reconciled_exact_once",cp2["count"]==2 and cp2["previous"]==cp1["sha256"])
    now=datetime.now(timezone.utc)
    new_front=front_issuer.issue("gateway-c6","gateway",now-timedelta(minutes=1),now+timedelta(hours=6),front_cert)
    new_back=back_issuer.issue("gateway-c6","gateway",now-timedelta(minutes=1),now+timedelta(hours=6),back_cert)
    api("replacement_unenrolled_denied","POST","/auth/cert/login",data={"name":"qe-gateway-c6"},ctx=new_back[0],want=(400,403))
    api("replacement_role_enroll","POST","/auth/cert/certs/qe-gateway-c6",admin,
        {"certificate":new_back[1].read_text(),"allowed_common_names":["gateway"],"token_policies":["qe-gateway"],
         "token_no_default_policy":True,"token_ttl":"300s","token_max_ttl":"300s","token_explicit_max_ttl":"300s",
         "token_type":"service","token_bound_cidrs":["127.0.0.1/32"]})
    begin=g.clock()
    auth=api("replacement_native_login","POST","/auth/cert/login",data={"name":"qe-gateway-c6"},ctx=new_back[0],want=(200,))["auth"]
    new_token=auth["client_token"]
    private.append(new_token)
    require(auth["policies"]==["qe-gateway"] and type(auth["lease_duration"]) is int and 0<auth["lease_duration"]<=300,
            "replacement privilege or TTL mismatch")
    deadline=begin+auth["lease_duration"]
    gate.issue({"front_pin":new_front[2],"backend_pin":new_back[2],"token_digest":token_digest(new_token)})
    deny("issued_replacement_denied",new_front[0])
    front_crl=front_issuer.revoke(old_front[1])
    back_crl=back_issuer.revoke(old_back[1])
    for old,new,crl,issuer in ((old_front,new_front,front_crl,front_issuer),(old_back,new_back,back_crl,back_issuer)):
        args=("verify","-purpose","sslclient","-CAfile",issuer.ca,"-CRLfile",crl,"-crl_check")
        bad=openssl(*args,old[1],check=False)
        require(bad.returncode!=0 and b"error 23 " in bad.stderr,"CRL did not retire current leaf")
        openssl(*args,new[1])
    check("signed_front_backend_crls_verified")
    api("backend_crl_upload","POST","/auth/cert/crls/qe-fixture-backend",admin,{"crl":back_crl.read_text()})
    crl_data=api("backend_crl_serial_readback","GET","/auth/cert/crls/qe-fixture-backend",admin,want=(200,))["data"]
    serial=openssl("x509","-in",old_back[1],"-serial","-noout").stdout.decode().strip()
    require(serial.startswith("serial=") and str(int(serial.split("=",1)[1],16)) in crl_data["serials"],"retired serial absent")
    api("retired_backend_login_denied","POST","/auth/cert/login",data={"name":"qe-gateway-c3"},ctx=old_back[0],want=(400,403))
    def native_version(obj):
        data=obj["data"]
        require(data["data"]=={"fixture":expected["fixture"]} and data["metadata"]["version"]==expected["version"],
                "native fixture version changed")
    native_version(api("old_bearer_survives_crl_before_revoke","GET",DATA,old_token,ctx=new_back[0],want=(200,)))
    api("retired_role_delete","DELETE","/auth/cert/certs/qe-gateway-c3",admin)
    api("native_token_explicit_revoke","POST","/auth/token/revoke",admin,{"token":old_token})
    api("retired_token_replay_replacement_cert_denied","GET",DATA,old_token,ctx=new_back[0],want=(403,))
    api("retired_token_replay_other_cert_denied","GET",DATA,old_token,ctx=back_ids["auditor"][0],want=(403,))
    api("replacement_native_wrong_path_denied","GET",META,new_token,ctx=new_back[0],want=(403,))
    native_version(api("replacement_native_same_version","GET",DATA,new_token,ctx=new_back[0],want=(200,)))
    gate.mark_revoked()
    staged_crl=work/"c6-replacement.crl"
    atomic(staged_crl,front_crl.read_bytes())
    replacement=binding(new_front,new_back,new_token,staged_crl,deadline)
    next_tls=crl_context(front_cert,front_key,front_ca,staged_crl,work/"c6-trust.pem")
    gate.validate(replacement)
    deny("validated_replacement_denied",new_front[0])
    installed=0
    old_tls=broker.tls
    def install(value):
        nonlocal installed
        require(b.canonical(value)==b.canonical(replacement),"incorrect replacement")
        # Reconcile actual native state immediately before the idempotent install.
        status,obj=call(new_back[0],"GET",DATA,new_token)
        require(status==200,"replacement native authorization unavailable")
        native_version(obj)
        require(call(new_back[0],"GET",DATA,old_token)[0]==403,"retired native token unexpectedly usable")
        broker.tls=next_tls
        broker.pins.pop(old_front[2],None)
        broker.pins[new_front[2]]="gateway"
        broker.upstream["gateway"]=(new_back[0],new_token)
        broker.rotation_binding=dict(value)
        broker.rotation_material_matches=RuntimeBinding(broker,new_front,new_back,next_tls,staged_crl)
        tokens["gateway"]=new_token
        front_ids["gateway"]=new_front
        back_ids["gateway"]=new_back
        require(broker.rotation_material_matches(value),"installed native binding mismatch")
        installed+=1
    supervisor.fault("stop-witness")
    try:
        try:
            gate.activate(install)
        except audit.ERRORS:
            check("activation_witness_outage_denied",installed==0 and broker.tls is old_tls)
        else:
            raise ValueError("activation bypassed witness outage")
        deny("activation_outage_no_install",new_front[0])
    finally:
        supervisor.fault("start-witness")
    child(gate,"activation")
    cp3=checkpoint()
    check("activation_witness_commit_abrupt_exit",cp3["count"]==3 and cp3["previous"]==cp2["sha256"] and
          gate.snapshot()["phase"]=="VALIDATED" and installed==0)
    deny("committed_audit_no_activation",new_front[0])
    def install_then_fail(value):
        install(value)
        raise RuntimeError("fixture interruption after actual in-process install")
    try:
        gate.activate(install_then_fail)
    except RuntimeError:
        check("install_before_active_interruption",installed==1 and gate.snapshot()["phase"]=="VALIDATED")
    else:
        raise ValueError("interrupted install published activation")
    deny("installed_replacement_still_denied",new_front[0])
    gate.activate(install)
    check("explicit_forward_recovery_exact_once",installed==2 and checkpoint()==cp3 and gate.snapshot()["generation"]==2)
    front("replacement_broker_native_read",new_front[0],body=expected)
    try:
        front_request(old_front[0],"GET",DATA)
    except TLS_FAILURES:
        rows.append({"case":"retired_front_tls_denied","transport_denied":True})
    else:
        raise ValueError("retired leaf admitted")
    api("retired_token_replay_after_recovery_denied","GET",DATA,old_token,ctx=new_back[0],want=(403,))
    # The audit gate cannot trust a stale asserted binding if the actual
    # upstream native bearer was replaced. Demonstrate no forward on mismatch.
    broker.upstream["gateway"]=(new_back[0],old_token)
    try:
        deny("runtime_token_binding_mismatch_denied",new_front[0])
    finally:
        broker.upstream["gateway"]=(new_back[0],new_token)
    front("runtime_binding_restored_native_read",new_front[0],body=expected)
    front("replacement_wrong_role_denied",new_front[0],403,META,{"error":"denied"})
    front("unrelated_auditor_survives",front_ids["auditor"][0],path=META,body={"version":expected["version"]})
    lookup("final_native_lookup",new_token)
    native_version(api("final_fixture_unchanged","GET",DATA,new_token,ctx=new_back[0],want=(200,)))
    report=receipt(supervisor.commit,rows,events.digest(initial),events.digest(replacement),trust_pin,cp3["sha256"])
    verify_nested(report,supervisor.commit)
    require(all(v.encode() not in b.encoded(report) for v in private),"private fixture material in C6 report")
    return report


def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("interrupt",))
    parser.add_argument("gate",type=Path)
    parser.add_argument("audit",type=Path)
    parser.add_argument("trust_pin")
    parser.add_argument("stage",choices=("lock","intent","activation"))
    args=parser.parse_args()
    interrupt(args.gate,args.audit,args.trust_pin,args.stage)


if __name__=="__main__":
    main()
