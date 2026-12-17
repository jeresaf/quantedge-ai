"""Additional live rotation exercise on the EXISTING actual OpenBao mTLS broker.

The same-UID fixture supervisor retains temporary root authority, then the
legacy caller revokes it. This is not the distinct-UID or production C2 gate.
"""
from datetime import datetime, timedelta, timezone
import http.client
from pathlib import Path
import ssl
import subprocess
import sys
import time

from deployment import phase21b_boundary as b
from deployment import phase21c3_gate as g
from deployment.phase21b_renewal import openssl
from deployment.phase21_openbao_fixture import call
from deployment.phase21_transport_identity import front_request

DATA="/qe-provider/data/openai"
META="/qe-provider/metadata/openai"
ENV={"PATH":"/usr/bin:/bin","LANG":"C","PYTHONDONTWRITEBYTECODE":"1"}
TLS_FAILURES=(ssl.SSLError,ConnectionResetError,BrokenPipeError,http.client.RemoteDisconnected)

def require(ok,msg):b.require(ok,msg)

def expiry(kind,path):
    args=("x509","-in",path,"-noout","-enddate") if kind=="cert" else ("crl","-in",path,"-noout","-nextupdate")
    raw=openssl(*args).stdout.decode("ascii").strip()
    prefix="notAfter=" if kind=="cert" else "nextUpdate="
    require(raw.startswith(prefix),"missing validity bound")
    return int(datetime.strptime(raw[len(prefix):],"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).timestamp())

def token_digest(token):return b.sha(token.encode("ascii"))

def interrupt(root,stage):
    r=subprocess.run([sys.executable,"-B","-m","deployment.phase21c3_gate","interrupt",
                      "--root",str(root),"--stage",stage],env=ENV,capture_output=True,timeout=10)
    require(r.returncode==97,"rotation helper did not exit at durable state")

def exercise(work,broker,front_cert,front_key,front_ca,back_cert,front_issuer,back_issuer,
             front_ids,back_ids,tokens,admin,private,expected,crl_context):
    """One scheduled gateway cutover; other mTLS roles retain existing grants."""
    rows=[]
    admin_ctx=back_ids["unregistered"][0]
    old_front,old_back,old_token=front_ids["gateway"],back_ids["gateway"],tokens["gateway"]
    old_crl=front_issuer.root/"revocations.pem"
    def check(name,ok):
        require(ok,"C3 check failed: "+name);rows.append({"case":name,"pass":True})
    def api(name,method,path,token=None,data=None,ctx=admin_ctx,want=(200,204)):
        status,obj=call(ctx,method,path,token,data)
        require(status in want,"C3 unexpected backend status: "+name+" "+str(status))
        rows.append({"case":name,"http_status":status});return obj
    def front(name,ctx,want=200,path=DATA,body=None):
        status,obj=front_request(ctx,"GET",path)
        require(status==want,"C3 unexpected broker status: "+name+" "+str(status))
        if body is not None:require(obj==body,"C3 broker state mismatch: "+name)
        require(all(t not in str(obj) for t in tokens.values()),"C3 token disclosure")
        rows.append({"case":name,"http_status":status});return obj
    def deny_tls(name,ctx):
        try:front_request(ctx,"GET",DATA)
        except TLS_FAILURES:rows.append({"case":name,"transport_denied":True})
        else:raise ValueError("C3 retired TLS leaf accepted")
    old_auth=api("old_gateway_native_token_lookup","POST","/auth/token/lookup",admin,{"token":old_token})["data"]
    ttl=old_auth["ttl"];require(type(ttl) is int and ttl>0 and ttl<=300,"invalid old native token TTL")
    initial={"front_pin":old_front[2],"backend_pin":old_back[2],"token_digest":token_digest(old_token),
             "crl_digest":b.sha(old_crl.read_bytes()),"cert_expires":min(expiry("cert",old_front[1]),expiry("cert",old_back[1])),
             "crl_expires":expiry("crl",old_crl),"token_expires":g.clock()+ttl}
    gate=g.Gate.create(work/"live-rotation-gate",initial)
    broker.rotation_binding=initial;broker.rotation_gate=gate
    front("initial_live_gateway_read",old_front[0],body=expected)
    check("not_due_no_rotation",not gate.begin_due(0))
    # Actual separate journal helper interruption at the scheduled lock marker.
    interrupt(gate.root,"begin");check("scheduled_lock_child_abrupt_exit",gate.snapshot()["phase"]=="LOCKED")
    front("locked_old_gateway_denied",old_front[0],503,body={"error":"rotation unavailable"})
    front("locked_auditor_denied",front_ids["auditor"][0],503,META,{"error":"rotation unavailable"})
    now=datetime.now(timezone.utc)
    new_front=front_issuer.issue("gateway-c3","gateway",now-timedelta(minutes=1),now+timedelta(hours=6),front_cert)
    new_back=back_issuer.issue("gateway-c3","gateway",now-timedelta(minutes=1),now+timedelta(hours=6),back_cert)
    api("replacement_backend_unenrolled_denied","POST","/auth/cert/login",data={"name":"qe-gateway-c3"},ctx=new_back[0],want=(400,403))
    api("replacement_backend_role_enroll","POST","/auth/cert/certs/qe-gateway-c3",admin,
        {"certificate":new_back[1].read_text(),"allowed_common_names":["gateway"],
         "token_policies":["qe-gateway"],"token_no_default_policy":True,
         "token_ttl":"300s","token_max_ttl":"300s","token_explicit_max_ttl":"300s",
         "token_type":"service","token_bound_cidrs":["127.0.0.1/32"]})
    auth=api("replacement_native_token_login","POST","/auth/cert/login",data={"name":"qe-gateway-c3"},ctx=new_back[0],want=(200,))["auth"]
    new_token=auth["client_token"];private.append(new_token)
    require(auth["policies"]==["qe-gateway"] and type(auth["lease_duration"]) is int and 0<auth["lease_duration"]<=300,"replacement privilege mismatch")
    new_deadline=g.clock()+auth["lease_duration"]
    replacement={"front_pin":new_front[2],"backend_pin":new_back[2],"token_digest":token_digest(new_token)}
    gate.issue(replacement)
    front("issued_replacement_still_denied",new_front[0],503,body={"error":"rotation unavailable"})
    front_crl=front_issuer.revoke(old_front[1]);back_crl=back_issuer.revoke(old_back[1])
    for leaf,crl,issuer,fresh_leaf in ((old_front[1],front_crl,front_issuer,new_front[1]),(old_back[1],back_crl,back_issuer,new_back[1])):
        bad=openssl("verify","-purpose","sslclient","-CAfile",issuer.ca,"-CRLfile",crl,"-crl_check",leaf,check=False)
        require(bad.returncode!=0 and b"error 23 " in bad.stderr,"old certificate not revoked by CRL")
        openssl("verify","-purpose","sslclient","-CAfile",issuer.ca,"-CRLfile",crl,"-crl_check",fresh_leaf)
    check("signed_front_and_backend_crls_verified",True)
    api("backend_signed_crl_reload","POST","/auth/cert/crls/qe-fixture-backend",admin,{"crl":back_crl.read_text()})
    readback=api("backend_crl_readback","GET","/auth/cert/crls/qe-fixture-backend",admin)["data"]
    serial=openssl("x509","-in",old_back[1],"-serial","-noout").stdout.decode().strip()
    require(serial.startswith("serial=") and str(int(serial.split("=",1)[1],16)) in readback["serials"],"old serial absent from CRL")
    api("old_backend_leaf_login_denied","POST","/auth/cert/login",data={"name":"qe-gateway-next"},ctx=old_back[0],want=(400,403))
    observed=api("native_old_bearer_survives_crl_until_revoke","GET",DATA,old_token,ctx=new_back[0],want=(200,))["data"]
    require(observed["data"]=={"fixture":expected["fixture"]} and observed["metadata"]["version"]==expected["version"],"native bearer state mismatch")
    api("retired_backend_role_delete","DELETE","/auth/cert/certs/qe-gateway-next",admin)
    api("actual_old_openbao_token_revoke","POST","/auth/token/revoke",admin,{"token":old_token})
    api("retired_token_replay_new_cert_denied","GET",DATA,old_token,ctx=new_back[0],want=(403,))
    api("retired_token_replay_other_cert_denied","GET",DATA,old_token,ctx=back_ids["auditor"][0],want=(403,))
    api("replacement_token_wrong_path_denied","GET",META,new_token,ctx=new_back[0],want=(403,))
    result=api("replacement_token_reads_same_version","GET",DATA,new_token,ctx=new_back[0],want=(200,))["data"]
    require(result["data"]=={"fixture":expected["fixture"]} and result["metadata"]["version"]==expected["version"],"replacement data mismatch")
    interrupt(gate.root,"revoked");check("revoked_marker_child_abrupt_exit",gate.snapshot()["phase"]=="REVOKED")
    front("revoked_stage_broker_denied",new_front[0],503,body={"error":"rotation unavailable"})
    next_tls=crl_context(front_cert,front_key,front_ca,front_crl,work/"c3-trust.pem")
    new_binding=dict(replacement,crl_digest=b.sha(front_crl.read_bytes()),
                     cert_expires=min(expiry("cert",new_front[1]),expiry("cert",new_back[1])),
                     crl_expires=expiry("crl",front_crl),token_expires=new_deadline)
    gate.validate(new_binding)
    front("validated_stage_broker_denied",new_front[0],503,body={"error":"rotation unavailable"})
    def fail(_):raise RuntimeError("injected install interruption")
    try:gate.activate(fail)
    except RuntimeError:pass
    else:raise ValueError("interrupted install unexpectedly passed")
    front("activation_failure_broker_denied",new_front[0],503,body={"error":"rotation unavailable"})
    def install(binding):
        broker.tls=next_tls;del broker.pins[old_front[2]];broker.pins[new_front[2]]="gateway"
        broker.upstream["gateway"]=(new_back[0],new_token);broker.rotation_binding=dict(binding)
        tokens["gateway"]=new_token;front_ids["gateway"]=new_front;back_ids["gateway"]=new_back
    gate.activate(install)
    check("forward_only_generation_advanced",gate.snapshot()["generation"]==2)
    front("replacement_gateway_live_read",new_front[0],body=expected)
    deny_tls("retired_front_tls_denied_after_reload",old_front[0])
    front("unrelated_auditor_survives",front_ids["auditor"][0],path=META,body={"version":expected["version"]})
    front("replacement_other_role_denied",new_front[0],403,META,{"error":"denied"})
    report=b.seal({"classification":"PHASE21C3_REAL_OPENBAO_LIVE_ROTATION_FIXTURE_ONLY","case_count":len(rows),
                   "cases":rows,"actual_openbao_token_revocation":True,"actual_signed_crl_reload":True,
                   "actual_broker_forward_only_recovery":True,"actual_abrupt_journal_child_exits":2,
                   "native_bearer_survived_crl_observed":True,"same_uid":True,"distinct_uid_reload":"NOT_TESTED",
                   "production_scheduler_deployed":False,"independent_execution_attestation":False,
                   "source_sha256":b.sha(Path(__file__).read_bytes()),"gate_sha256":b.sha(Path(g.__file__).read_bytes()),**b.AUTHORITY})
    from deployment.phase21c3_evidence import hosted_nested
    hosted_nested(report)
    return report
