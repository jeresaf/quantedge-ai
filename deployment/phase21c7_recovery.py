"""Separate-UID native broker restart fixture, opt-in and non-production.

Root owns disposable issuance and immutable credential generations. Broker
runs as the audit producer; OpenBao, sinks, witness and reader are distinct.
The fixture persists synthetic bearers in private read-only files; production
protected storage, independent administrators and a persistent Bao store are
not established.
"""
import argparse
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
import select
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_gate as g
from deployment import phase21c4_audit as a
from deployment import phase21c4_qualification as q4
from deployment import phase21c4_transfer as transfer
from deployment import phase21c5_events as e
from deployment import phase21c6_openbao as c6
from deployment import phase21c6_hosted as h6
from deployment.phase21c5_gate import AuditGate
from deployment.phase21b_renewal import openssl

MODULE="deployment.phase21c7_recovery"
require=b.require
BROKER_UID=a.UIDS["producer"]
BAO_UID=11010
CASES=(
 "distinct_native_and_audit_principals", "root_owned_generation_read_only",
 "broker_native_key_and_audit_storage_denied", "native_broker_key_token_journal_denied",
 "signed_genesis", "initial_native_read", "initial_custodian_write",
 "initial_auditor_metadata", "broker_sigkill_active", "listener_absent_after_kill",
 "active_restart_exact_binding", "active_restart_same_checkpoint",
 "active_witness_outage_read_denied", "active_witness_outage_write_denied",
 "witness_restored_same_version", "rotation_intent_committed", "locked_old_read_denied",
 "replacement_certificate_unenrolled_denied", "replacement_native_login",
 "replacement_token_least_privilege", "issued_read_denied",
 "signed_front_backend_crls", "retired_native_login_denied",
 "old_bearer_survives_crl", "old_bearer_explicit_revocation",
 "retired_bearer_replay_replacement_denied", "retired_bearer_replay_other_certificate_denied",
 "validated_old_broker_denied", "broker_sigkill_before_activation",
 "validated_replacement_restart_denied", "audit_outage_activation_denied",
 "actual_activation_broker_exit_after_install", "checkpoint_committed_gate_validated",
 "restart_with_committed_audit_still_denied", "exact_forward_activation",
 "replacement_native_read_same_version", "retired_front_tls_denied",
 "replacement_wrong_role_denied", "unrelated_auditor_survives",
 "replacement_broker_sigkill", "stale_generation_restart_denied",
 "final_active_restart_exact_binding", "final_checkpoint_did_not_advance",
 "native_process_survived_all_broker_restarts", "native_fixture_unchanged",
 "private_material_not_in_audit", "distinct_recipient_verified",
)
SOURCE_PATHS=(*c6.SOURCES,"deployment/phase21c7_recovery.py")


def public_binding(path):
    return g.binding(g.strict(path.read_bytes()))


def material_binding(front,back,token,crl,cert_deadline,crl_deadline,token_deadline):
    return g.binding({"front_pin":c6.leaf_pin(front),"backend_pin":c6.leaf_pin(back),
                      "token_digest":c6.token_digest(token),"crl_digest":b.sha(o.regular(crl,128*1024)),
                      "cert_expires":cert_deadline,"crl_expires":crl_deadline,"token_expires":token_deadline})


def check_file(path, uid):
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid==uid and
            stat.S_IMODE(st.st_mode)==0o440 and 0<st.st_size<=128*1024,"unsafe credential material")
    return path


def read_token(path, uid):
    token=check_file(path,uid).read_text(encoding="ascii")
    require(1<len(token)<=1024 and all(33<=ord(ch)<=126 for ch in token),"invalid fixture bearer")
    return token


def bundle(root,generation):
    require(type(generation) is int and generation in (1,2),"invalid generation")
    return root/"broker-credentials"/str(generation)


def gate_for(root,trust_pin):
    return AuditGate(root/"producer"/"gate",root,True,trust_pin)


def load_material(root,generation):
    from deployment.phase21c3_openbao import expiry
    from deployment.phase21_transport_identity import client_context, ROLES
    from deployment.phase21_certificate_lifecycle import crl_context
    public=root/"public"
    common=root/"broker-credentials"
    private=bundle(root,generation)
    for directory in (common,private):
        st=directory.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_gid==BROKER_UID
                and stat.S_IMODE(st.st_mode)==0o750,"unsafe credential directory")
    def owned(path):return check_file(path,BROKER_UID)
    manifest=public_binding(owned(private/"binding.json"))
    token=read_token(private/"gateway.token",BROKER_UID)
    front=owned(private/"front.pem");back=owned(private/"backend.pem");crl=owned(private/"front.crl")
    actual=material_binding(front,back,token,crl,min(expiry("cert",front),expiry("cert",back)),
                            expiry("crl",crl),manifest["token_expires"])
    require(actual==manifest,"generation material mismatch")
    openssl("crl","-in",crl,"-CAfile",public/"front-ca.pem","-verify","-noout")
    # The combined CA/CRL is constructed in private broker-owned runtime, not
    # writable credential storage. The original signed CRL stays read-only.
    tls=crl_context(owned(common/"server.pem"),owned(common/"server.key"),public/"front-ca.pem",
                    crl,root/"producer"/"front-trust.pem")
    ctx=client_context(public/"backend.pem")
    ctx.load_cert_chain(back,owned(private/"backend.key"))
    upstream={"gateway":(ctx,token)}
    pins={actual["front_pin"]:"gateway"}
    for role in ("custodian","auditor"):
        other=client_context(public/"backend.pem")
        other.load_cert_chain(owned(common/(role+".pem")),owned(common/(role+".key")))
        upstream[role]=(other,read_token(common/(role+".token"),BROKER_UID))
        pins[c6.leaf_pin(owned(common/(role+"-front.pem")))]=role
    return (actual,tls,upstream,pins,(None,front,actual["front_pin"]),(ctx,back,actual["backend_pin"]),crl)


def native_reconcile(root, server, generation):
    from deployment.phase21_openbao_fixture import call
    ctx,token=server.upstream["gateway"]
    status,obj=call(ctx,"GET",c6.DATA,token)
    require(status==200 and obj["data"]["metadata"]["version"] in (1,2),"native gateway state unavailable")
    require(call(ctx,"GET",c6.META,token)[0]==403,"gateway privilege broadened")
    if generation==2:
        retired=read_token(bundle(root,1)/"gateway.token",BROKER_UID)
        require(call(ctx,"GET",c6.DATA,retired)[0]==403,"retired bearer still admitted")


def broker(root,trust_pin,generation,mode):
    from deployment.phase21_process_isolation import identity
    from deployment.phase21_transport_identity import FrontServer, Handler, FRONT_PORT
    q4.isolated()
    identity(os.getpid(),BROKER_UID)
    gate=gate_for(root,trust_pin)
    value,tls,upstream,pins,front,back,crl=load_material(root,generation)
    with FrontServer(("127.0.0.1",FRONT_PORT),Handler) as server:
        server.audit_path=root/"producer"/"front.jsonl"
        server.decisions=[]
        server.rotation_gate=gate
        def install(expected):
            require(expected==value,"incorrect generation")
            server.tls,server.upstream,server.pins=tls,upstream,pins
            server.rotation_binding=value
            server.rotation_material_matches=c6.RuntimeBinding(server,front,back,tls,crl)
            require(server.rotation_material_matches(value),"runtime material mismatch")
        install(value)
        if mode in ("activate","activate-crash"):
            require(generation==2,"invalid activation generation")
            def validated(expected):
                install(expected)
                native_reconcile(root,server,generation)
            gate.activate(validated,"after-install" if mode=="activate-crash" else "none")
        else:
            require(mode in ("serve","serve-durable"),"invalid broker mode")
            if mode=="serve-durable":
                from deployment.phase21c8_durable import DurableGuard
                require(generation==2,"durable recovery requires replacement generation")
                server.rotation_material_matches=DurableGuard(root,server,server.rotation_material_matches)
            else:
                with gate.admission(value) as active:
                    if active is not None:
                        native_reconcile(root,server,generation)
        print("READY",flush=True)
        server.serve_forever()


def transition(root,trust_pin,action):
    q4.isolated()
    from deployment.phase21_process_isolation import identity
    identity(os.getpid(),BROKER_UID)
    if action=="genesis":
        g.Gate.create(root/"producer"/"gate",public_binding(bundle(root,1)/"binding.json"))
        gate_for(root,trust_pin).genesis()
    else:
        gate=gate_for(root,trust_pin)
        if action=="lock":require(gate.begin_due(86400),"not due")
        elif action=="issue":gate.issue({k:public_binding(bundle(root,2)/"binding.json")[k] for k in g.KEYS[:3]})
        elif action=="revoked":gate.mark_revoked()
        elif action=="validate":gate.validate(public_binding(bundle(root,2)/"binding.json"))
        else:raise ValueError("invalid transition")


def source_hashes():
    base=Path(__file__).resolve().parents[1]
    return {p:b.sha((base/p).read_bytes()) for p in SOURCE_PATHS}


def receipt(commit,rows,initial,replacement,trust_pin,checkpoint,archive_pin):
    return b.seal({"classification":"PHASE21C7_DISTINCT_UID_NATIVE_BROKER_RESTART_FIXTURE_ONLY",
                   "candidate_commit":commit,"cases":rows,"case_count":len(rows),"source_sha256":source_hashes(),
                   "initial_binding_sha256":initial,"replacement_binding_sha256":replacement,"trust_pin":trust_pin,
                   "checkpoint_pin":checkpoint,"public_archive_sha256":archive_pin,"binary_sha256":h6.BINARY_PIN,
                   "broker_uid":BROKER_UID,"openbao_uid":BAO_UID,"audit_uids":{n:a.UIDS[n] for n in o.NAMES},
                   "actual_broker_sigkill_count":6,"actual_activation_process_exit_after_install":True,
                   "native_openbao_survived":True,"native_openbao_restarted":False,"native_store_persistent":False,
                   "native_token_revocation":True,"actual_tls13_mtls":True,"actual_signed_front_backend_crls":True,
                   "root_owned_read_only_synthetic_bearers":True,"production_protected_storage":False,
                   "signed_rotation_events":3,"signed_rotation_records":6,"distinct_recipient_verified":True,
                   "actual_cross_host_transfer":False,"independent_admin_or_hardware_custody":False,
                   "actual_c1_c2_vm_acceptance":False,"independent_execution_attestation":False,**b.AUTHORITY})


def verify(report,commit,report_pin,archive):
    b.candidate(commit)
    require(type(report) is dict and b.sha(b.encoded(report))==report_pin,"report pin mismatch")
    rows=report["cases"]
    require(rows==list(CASES),"C7 case inventory")
    pins=[report[k] for k in ("initial_binding_sha256","replacement_binding_sha256","trust_pin","checkpoint_pin","public_archive_sha256")]
    require(all(g.pin(p) and p!=o.ZERO for p in pins) and pins[0]!=pins[1],"C7 pin inventory")
    require(b.canonical(report)==b.canonical(receipt(commit,rows,*pins)),"C7 report or source mismatch")
    h6.validate_public(archive,pins[-1],report)
    return b.seal({"classification":"PHASE21C7_PINNED_DISTINCT_UID_NATIVE_RESTART_FIXTURE_VERIFIED_ONLY",
                   "candidate_commit":commit,"report_pin":report_pin,"public_archive_sha256":pins[-1],
                   "native_cases":len(rows),"broker_uid":BROKER_UID,"openbao_uid":BAO_UID,
                   "actual_broker_sigkill_count":6,"actual_cross_host_transfer":False,
                   "independent_execution_attestation":False,**b.AUTHORITY})


def configure_fixture_kv(call,*,attempts=50,sleep=time.sleep):
    """Wait for the just-created KV v2 mount; never retry a mutation.

    call is bound to the private fixture admin and exact native endpoint.
    Only transient 400/404 on the config GET are tolerated. CAS must be
    explicitly configured and read back before policies or credentials exist.
    """
    require(type(attempts) is int and 1<=attempts<=50,"bounded KV readiness")
    path="/qe-provider/config"
    for i in range(attempts):
        status,obj=call("GET",path,None)
        if status==200:
            require(type(obj.get("data",{}).get("cas_required")) is bool,"KV v2 config shape")
            break
        require(status in (400,404),"unexpected KV readiness status "+str(status))
        if i+1<attempts:sleep(.1)
    else:raise ValueError("KV v2 config not ready")
    status,_=call("POST",path,{"cas_required":True})
    require(status in (200,204),"native CAS configuration refused")
    status,obj=call("GET",path,None)
    require(status==200 and obj.get("data",{}).get("cas_required") is True,"native CAS readback refused")


def qualify(commit,binary,out,archive_output,recovery=None):
    from deployment import phase21_process_isolation as pi
    from deployment.phase21_openbao_fixture import call
    from deployment.phase21_transport_identity import identities,server_certificate,front_request,ROLES,FRONT_PORT
    from deployment.phase21_certificate_lifecycle import FixtureCA
    from deployment.phase21c3_openbao import expiry
    from quantedge.phase21_identity import plan
    from quantedge.experiment_registry import canonical
    import http.client
    import shutil
    b.candidate(commit)
    q4.isolated()
    require(os.geteuid()==0 and os.getpid()!=1 and os.getppid()==1,"private namespace root supervisor required")
    pi.unused_ids()
    require(b.sha(o.regular(binary,256*1024*1024))==h6.BINARY_PIN,"pinned native binary required")
    rows=[]
    def check(name,condition=True):
        require(condition and len(rows)<len(CASES) and CASES[len(rows)]==name,"C7 case failed: "+name)
        rows.append(name)
    with tempfile.TemporaryDirectory(prefix="qe21c7-",dir="/tmp") as td:
        root=Path(td)
        f=q4.Fixture(root,True,rotation=True)
        native=proxy=None
        logs=[]
        killed=0
        def private_dir(path,uid=None):
            path.mkdir(mode=0o700)
            if uid is not None:os.chown(path,uid,uid)
            return path
        def credential_dir(path,uid):
            path.mkdir(mode=0o750)
            os.chown(path,0,uid);path.chmod(0o750)
            return path
        def write_credential(path,raw,uid):
            b.write_new(path,raw);os.chown(path,0,uid);path.chmod(0o440)
            return path
        def copy_credential(src,dst,uid):
            return write_credential(dst,Path(src).read_bytes(),uid)
        def stop_proxy():
            nonlocal proxy,killed
            require(proxy is not None and proxy.poll() is None,"broker not alive")
            proxy.kill();require(proxy.wait(timeout=5)==-signal.SIGKILL,"broker not SIGKILLed")
            proxy.stdout.close()
            proxy=None;killed+=1
        def spawn_proxy(mode,generation,expected=None):
            nonlocal proxy
            require(proxy is None,"broker already running")
            cmd,env=f.command("producer",MODULE,("broker",root,trust_pin,str(generation),mode))
            log=(issuer/("broker-log-"+str(len(logs)))).open("wb");logs.append(log)
            p=subprocess.Popen(cmd,env=env,cwd=f.source,umask=0o077,stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE,stderr=log)
            if expected is not None:
                try:require(p.wait(timeout=25)==expected,"broker unexpected exit")
                finally:
                    if p.poll() is None:p.kill();p.wait(timeout=5)
                    p.stdout.close()
                return
            proxy=p
            require(bool(select.select([p.stdout],[],[],25)[0]) and p.stdout.readline(32)==b"READY\n"
                    and p.poll() is None,"broker readiness failed")
            pi.identity(p.pid,BROKER_UID)
        def change(action):
            cmd,env=f.command("producer",MODULE,("transition",root,trust_pin,action))
            p=subprocess.run(cmd,env=env,cwd=f.source,umask=0o077,capture_output=True,timeout=30)
            require(p.returncode==0,"gate transition failed: "+action)
        def state():
            return g.strict((root/"producer"/"gate"/"state.json").read_bytes())
        def req(name,context,status,path=c6.DATA,method="GET",payload=None,expected=None,no_forward=False):
            before=audit.stat().st_size
            actual,data=front_request(context,method,path,body=payload)
            check(name,actual==status and (expected is None or data==expected) and
                  (not no_forward or audit.stat().st_size==before))
            return data
        def deny(name,context,path=c6.DATA,method="GET",payload=None):
            return req(name,context,503,path,method,payload,{"error":"rotation unavailable"},True)
        try:
            for n in o.NAMES:f.start(n)
            for n in o.NAMES:pi.identity(f.processes[n].pid,a.UIDS[n])
            trust_pin=b.sha(a.trust(root)[0])
            empty=f.checkpoint()
            f.run("producer","init-producer","--pin",empty["sha256"])
            public=root/"public";public.mkdir(mode=0o755);public.chmod(0o755)
            issuer=private_dir(root/"issuer")
            back=private_dir(issuer/"back");front=private_dir(issuer/"front")
            back_cert,back_key=server_certificate(back)
            front_cert,front_key=server_certificate(front)
            back_ca,back_ids=identities(issuer/"backend-ids",back_cert,"c7-back")
            front_ca,front_ids=identities(issuer/"front-ids",front_cert,"c7-front")
            for src,dst in ((back_cert,"backend.pem"),(front_cert,"front.pem"),(front_ca,"front-ca.pem"),(back_ca,"backend-ca.pem")):
                pi.copy_public(src,public/dst)
            front_issuer=FixtureCA(issuer/"front-issuer",front_ca,front_ca.parent/"ca.key","1000")
            back_issuer=FixtureCA(issuer/"back-issuer",back_ca,back_ca.parent/"ca.key","2000")
            initial_crl=front_issuer.root/"revocations.pem"
            openssl("ca","-batch","-config",front_issuer.config,"-gencrl","-out",initial_crl)
            common=credential_dir(root/"broker-credentials",BROKER_UID)
            bao_creds=credential_dir(root/"native-credentials",BAO_UID)
            bao_home=private_dir(root/"native-runtime",BAO_UID)
            for path,dest,uid in ((front_cert,common/"server.pem",BROKER_UID),(front_key,common/"server.key",BROKER_UID),
                                  (back_cert,bao_creds/"server.pem",BAO_UID),(back_key,bao_creds/"server.key",BAO_UID)):
                copy_credential(path,dest,uid)
            for role in ("custodian","auditor"):
                c=back_ids[role][1]
                copy_credential(c,common/(role+".pem"),BROKER_UID)
                copy_credential(c.with_suffix(".key"),common/(role+".key"),BROKER_UID)
                copy_credential(front_ids[role][1],common/(role+"-front.pem"),BROKER_UID)
            exe=pi.copy_public(binary,public/"bao");exe.chmod(0o555)
            audit=bao_home/"audit.jsonl";audit.touch(mode=0o600);os.chown(audit,BAO_UID,BAO_UID)
            front_audit=root/"producer"/"front.jsonl";front_audit.touch(mode=0o600);os.chown(front_audit,BROKER_UID,BROKER_UID)
            config=bao_creds/"server.hcl"
            storage='storage "inmem" {}\n' if recovery is None else recovery.storage(bao_home)
            clustering='disable_clustering = true\n' if recovery is None else 'cluster_addr = "https://127.0.0.1:18202"\n'
            cluster_listener='' if recovery is None else ' cluster_address = "127.0.0.1:18202"\n'
            write_credential(config,('disable_mlock = true\nui = false\n'+clustering+
                 'unsafe_allow_api_audit_creation = true\n'+storage+
                 'api_addr = "https://127.0.0.1:18200"\nlistener "tcp" {\n'
                 ' address = "127.0.0.1:18200"\n'+cluster_listener+' tls_cert_file = "'+str(bao_creds/"server.pem")+
                 '"\n tls_key_file = "'+str(bao_creds/"server.key")+
                 '"\n tls_min_version = "tls13"\n tls_require_and_verify_client_cert = true\n'
                 ' tls_client_ca_file = "'+str(public/"backend-ca.pem")+'"\n}\n').encode(),BAO_UID)
            log=(issuer/"native.log").open("wb");logs.append(log)
            native=pi.launch(f.source,bao_home,"openbao",[str(exe),"server","-config",str(config)],
                             stdin=subprocess.DEVNULL,stdout=log,stderr=log)
            admin_ctx=back_ids["unregistered"][0]
            for _ in range(150):
                if native.poll() is not None:
                    # Pre-initialization diagnostic only; no credentials exist yet.
                    diagnostic=(issuer/"native.log").read_text(errors="replace")[-1600:]
                    raise ValueError("native OpenBao exited before initialization: "+diagnostic)
                try:
                    if call(admin_ctx,"GET","/sys/health")[0] in (200,501,503):break
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            else:raise ValueError("native backend not ready")
            native_identity=pi.identity(native.pid,BAO_UID)
            def api(method,path,t=None,data=None,ctx=admin_ctx,want=(200,204)):
                status,obj=call(ctx,method,path,t,data)
                require(status in want,"unexpected native status: "+method+" "+path+" "+str(status))
                return obj
            init=api("PUT","/sys/init",data={"secret_shares":1,"secret_threshold":1})
            admin,unseal=init["root_token"],init["keys_base64"][0]
            private=[admin,unseal]
            require(api("PUT","/sys/unseal",data={"key":unseal})["sealed"] is False,"unseal failed")
            if recovery is not None:recovery.wait_active(admin_ctx)
            api("PUT","/sys/audit/qe-file",admin,{"type":"file","options":{"file_path":str(audit),"log_raw":"false"}})
            api("POST","/sys/mounts/qe-provider",admin,{"type":"kv","options":{"version":"2"}})
            configure_fixture_kv(lambda method,path,data:call(admin_ctx,method,path,admin,data))
            for role,doc in plan(commit)["acl_documents"].items():
                api("PUT","/sys/policies/acl/qe-"+role,admin,{"policy":canonical(doc)})
            api("POST","/sys/auth/cert",admin,{"type":"cert"})
            def enroll(name,role,leaf):
                api("POST","/auth/cert/certs/"+name,admin,{"certificate":leaf[1].read_text(),
                    "allowed_common_names":[role],"token_policies":["qe-"+role],"token_no_default_policy":True,
                    "token_ttl":"300s","token_max_ttl":"300s","token_explicit_max_ttl":"300s",
                    "token_type":"service","token_bound_cidrs":["127.0.0.1/32"]})
            def login(name,role,leaf):
                now=g.clock()
                auth=api("POST","/auth/cert/login",data={"name":name},ctx=leaf[0],want=(200,))["auth"]
                require(auth["policies"]==["qe-"+role] and 0<auth["lease_duration"]<=300,"native role mismatch")
                token=auth["client_token"];private.append(token)
                return token,now+auth["lease_duration"]
            for role in ("custodian","auditor"):
                enroll("qe-"+role,role,back_ids[role])
                t,_=login("qe-"+role,role,back_ids[role])
                write_credential(common/(role+".token"),t.encode(),BROKER_UID)
            old_front,old_back=front_ids["gateway"],back_ids["gateway"]
            enroll("qe-gateway-old","gateway",old_back)
            old_token,old_deadline=login("qe-gateway-old","gateway",old_back)
            def provision(number,front_leaf,back_leaf,token,deadline,crl):
                p=credential_dir(bundle(root,number),BROKER_UID)
                for src,dst in ((front_leaf[1],"front.pem"),(back_leaf[1],"backend.pem"),
                                (back_leaf[1].with_suffix(".key"),"backend.key"),(crl,"front.crl")):
                    copy_credential(src,p/dst,BROKER_UID)
                write_credential(p/"gateway.token",token.encode(),BROKER_UID)
                value=material_binding(p/"front.pem",p/"backend.pem",token,p/"front.crl",
                       min(expiry("cert",p/"front.pem"),expiry("cert",p/"backend.pem")),expiry("crl",p/"front.crl"),deadline)
                write_credential(p/"binding.json",b.encoded(value),BROKER_UID)
                return value
            initial=provision(1,old_front,old_back,old_token,old_deadline,initial_crl)
            v1,v2=("fabricated-"+secrets.token_hex(24) for _ in range(2))
            private += [v1,v2]
            api("POST",c6.DATA,admin,{"options":{"cas":0},"data":{"fixture":v1}})
            change("genesis")
            cp1=f.checkpoint()
            if recovery is not None:
                recovery.configure(f,root,issuer,bao_home,exe,config,admin_ctx,unseal,logs,native)
                recovery.pre_rotation(cp1["sha256"],e.digest(initial))
                native=recovery.native
                native_identity=pi.identity(native.pid,BAO_UID)
            spawn_proxy("serve",1)
            check("distinct_native_and_audit_principals",len({BROKER_UID,BAO_UID,*[a.UIDS[n] for n in o.NAMES]})==5)
            cmd,env=f.command("producer",MODULE,("own-probe",root,trust_pin,"1","serve"))
            p=subprocess.run(cmd,env=env,cwd=f.source,umask=0o077,capture_output=True,timeout=10)
            check("root_owned_generation_read_only",p.returncode==0)
            spec={"files":[str(bao_creds/"server.key"),str(audit),*[str(root/n/"key.pem") for n in o.NAMES]],
                  "dirs":[str(bao_creds),str(bao_home),str(issuer),*[str(root/n) for n in o.NAMES]],
                  "pids":[native.pid,*[f.processes[n].pid for n in o.NAMES]]}
            check("broker_native_key_and_audit_storage_denied",f.run("producer","probe","--request",b.canonical(spec).decode())=={"denied":True})
            cfg={"role":"openbao","mode":"probe","key":str(bao_creds/"server.key"),
                 "deny_files":[str(common/"server.key"),str(bundle(root,1)/"gateway.token"),str(root/"producer"/"gate"/"state.json"),
                               *[str(root/n/"key.pem") for n in o.NAMES]],
                 "deny_dirs":[str(common),str(root/"producer"),str(issuer),*[str(root/n) for n in o.NAMES]],
                 "deny_pids":[proxy.pid,*[f.processes[n].pid for n in o.NAMES]]}
            obj=pi.read_worker(f.source,{"openbao":bao_home},"openbao",cfg)
            check("native_broker_key_token_journal_denied",obj["own_key_readable_not_writable"] and obj["cross_process_denials"]==16)
            check("signed_genesis",cp1["count"]==1)
            req("initial_native_read",old_front[0],200,expected={"fixture":v1,"version":1})
            req("initial_custodian_write",front_ids["custodian"][0],200,method="POST",payload={"cas":1,"fixture":v2},expected={"version":2})
            req("initial_auditor_metadata",front_ids["auditor"][0],200,c6.META,expected={"version":2})
            stop_proxy();check("broker_sigkill_active")
            try:front_request(old_front[0],"GET",c6.DATA)
            except OSError:check("listener_absent_after_kill")
            else:raise ValueError("listener survived broker kill")
            expected={"fixture":v2,"version":2}
            spawn_proxy("serve",1)
            req("active_restart_exact_binding",old_front[0],200,expected=expected)
            check("active_restart_same_checkpoint",f.checkpoint()==cp1)
            f.stop("witness")
            deny("active_witness_outage_read_denied",old_front[0])
            deny("active_witness_outage_write_denied",front_ids["custodian"][0],method="POST",payload={"cas":2,"fixture":v1})
            f.start("witness")
            req("witness_restored_same_version",old_front[0],200,expected=expected)
            change("lock");cp2=f.checkpoint()
            check("rotation_intent_committed",cp2["count"]==2 and cp2["previous"]==cp1["sha256"])
            deny("locked_old_read_denied",old_front[0])
            now=datetime.now(timezone.utc)
            new_front=front_issuer.issue("gateway-c7","gateway",now-timedelta(minutes=1),now+timedelta(hours=6),front_cert)
            new_back=back_issuer.issue("gateway-c7","gateway",now-timedelta(minutes=1),now+timedelta(hours=6),back_cert)
            api("POST","/auth/cert/login",data={"name":"qe-gateway-new"},ctx=new_back[0],want=(400,403))
            check("replacement_certificate_unenrolled_denied")
            enroll("qe-gateway-new","gateway",new_back)
            new_token,new_deadline=login("qe-gateway-new","gateway",new_back);check("replacement_native_login")
            api("GET",c6.META,new_token,ctx=new_back[0],want=(403,))
            check("replacement_token_least_privilege")
            # Stage root-controlled provisioned generation, but do not publish
            # ACTIVE before actual native revocation and signed audit commit.
            new_crl=front_issuer.revoke(old_front[1]);backend_crl=back_issuer.revoke(old_back[1])
            replacement=provision(2,new_front,new_back,new_token,new_deadline,new_crl)
            change("issue");deny("issued_read_denied",new_front[0])
            for old,new,crl,ca in ((old_front,new_front,new_crl,front_ca),(old_back,new_back,backend_crl,back_ca)):
                args=("verify","-purpose","sslclient","-CAfile",ca,"-CRLfile",crl,"-crl_check")
                bad=openssl(*args,old[1],check=False)
                require(bad.returncode!=0 and b"error 23 " in bad.stderr,"retired certificate not revoked")
                openssl(*args,new[1])
            check("signed_front_backend_crls")
            api("POST","/auth/cert/crls/qe-fixture-backend",admin,{"crl":backend_crl.read_text()})
            crl_read=api("GET","/auth/cert/crls/qe-fixture-backend",admin,want=(200,))["data"]
            serial=openssl("x509","-in",old_back[1],"-serial","-noout").stdout.decode().strip()
            require(str(int(serial.split("=",1)[1],16)) in crl_read["serials"],"native CRL serial absent")
            api("POST","/auth/cert/login",data={"name":"qe-gateway-old"},ctx=old_back[0],want=(400,403))
            check("retired_native_login_denied")
            def unchanged(t,ctx):
                data=api("GET",c6.DATA,t,ctx=ctx,want=(200,))["data"]
                return data["data"]=={"fixture":v2} and data["metadata"]["version"]==2
            check("old_bearer_survives_crl",unchanged(old_token,new_back[0]))
            api("DELETE","/auth/cert/certs/qe-gateway-old",admin)
            api("POST","/auth/token/revoke",admin,{"token":old_token})
            check("old_bearer_explicit_revocation")
            api("GET",c6.DATA,old_token,ctx=new_back[0],want=(403,));check("retired_bearer_replay_replacement_denied")
            api("GET",c6.DATA,old_token,ctx=back_ids["auditor"][0],want=(403,));check("retired_bearer_replay_other_certificate_denied")
            change("revoked");change("validate")
            deny("validated_old_broker_denied",old_front[0])
            stop_proxy();check("broker_sigkill_before_activation")
            spawn_proxy("serve",2);deny("validated_replacement_restart_denied",new_front[0]);stop_proxy()
            f.stop("witness")
            spawn_proxy("activate",2,expected=1)
            check("audit_outage_activation_denied",state()["phase"]=="VALIDATED")
            f.start("witness")
            spawn_proxy("activate-crash",2,expected=97)
            check("actual_activation_broker_exit_after_install")
            cp3=f.checkpoint()
            check("checkpoint_committed_gate_validated",cp3["count"]==3 and cp3["previous"]==cp2["sha256"] and state()["phase"]=="VALIDATED")
            spawn_proxy("serve",2);deny("restart_with_committed_audit_still_denied",new_front[0]);stop_proxy()
            spawn_proxy("activate",2)
            check("exact_forward_activation",state()["phase"]=="ACTIVE" and state()["generation"]==2 and f.checkpoint()==cp3)
            req("replacement_native_read_same_version",new_front[0],200,expected=expected)
            try:front_request(old_front[0],"GET",c6.DATA)
            except c6.TLS_FAILURES:check("retired_front_tls_denied")
            else:raise ValueError("retired TLS admitted")
            req("replacement_wrong_role_denied",new_front[0],403,c6.META,expected={"error":"denied"})
            req("unrelated_auditor_survives",front_ids["auditor"][0],200,c6.META,expected={"version":2})
            stop_proxy();check("replacement_broker_sigkill")
            spawn_proxy("serve",1);deny("stale_generation_restart_denied",old_front[0]);stop_proxy()
            spawn_proxy("serve",2)
            req("final_active_restart_exact_binding",new_front[0],200,expected=expected)
            check("final_checkpoint_did_not_advance",f.checkpoint()==cp3 and killed==6)
            check("native_process_survived_all_broker_restarts",native.poll() is None and pi.identity(native.pid,BAO_UID)==native_identity)
            check("native_fixture_unchanged",unchanged(new_token,new_back[0]))
            api("GET",c6.DATA,old_token,ctx=new_back[0],want=(403,))
            if recovery is not None:
                stop_proxy()
                spawn_proxy("serve-durable",2)
                recovery.exercise(cp3["sha256"],e.digest(replacement),proxy,admin,
                                  old_token,new_token,old_back,new_back,back_ids["auditor"],
                                  old_front,new_front,front_ids["custodian"],front_ids["auditor"],
                                  v1,v2,serial,private)
                native=recovery.native
            for path in (audit,front_audit):
                raw=o.regular(path,16*262144)
                require(raw and all(x.encode() not in raw for x in private),"audit private material exposed")
            check("private_material_not_in_audit")
            archive,archive_pin=f.pack("c7-final",cp3["sha256"],trust_pin)
            received=f.transfer_copy(archive,"c7-final.zip")
            rr=f.receive(received,"restored",cp3["sha256"],trust_pin,archive_pin)
            check("distinct_recipient_verified",rr["events"]==3 and rr["signed_records"]==6 and rr["rotation_generation"]==2)
            report=(receipt(commit,rows,e.digest(initial),e.digest(replacement),trust_pin,cp3["sha256"],archive_pin)
                    if recovery is None else recovery.receipt(commit,rows,e.digest(initial),e.digest(replacement),
                                                              trust_pin,cp3["sha256"],archive_pin))
            h6.validate_public(archive,archive_pin,report)
            require(rows==list(CASES) and all(x.encode() not in b.encoded(report) for x in private),"C7 report disclosure/inventory")
            b.write_new(archive_output,o.regular(archive,transfer.LIMIT))
            b.write_new(out,b.encoded(report))
            return report
        finally:
            if recovery is not None:
                recovery.close()
            for p in (proxy,native):
                if p is not None:
                    if p.poll() is None:p.kill();p.wait(timeout=5)
                    if p.stdout:p.stdout.close()
            for log in logs:log.close()
            f.close()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("qualify","verify","broker","transition","own-probe"))
    p.add_argument("params",nargs="*")
    p.add_argument("--commit")
    p.add_argument("--binary",type=Path)
    p.add_argument("--output",type=Path)
    p.add_argument("--archive",type=Path)
    p.add_argument("--report",type=Path)
    p.add_argument("--report-pin")
    args=p.parse_args()
    if args.action=="qualify":
        r=qualify(args.commit,args.binary,args.output,args.archive)
        print(b.canonical({"classification":r["classification"],"case_count":r["case_count"]}).decode())
    elif args.action=="verify":
        r=verify(o.json_strict(o.regular(args.report)),args.commit,args.report_pin,args.archive)
        b.write_new(args.output,b.encoded(r))
        print(b.canonical(r).decode())
    elif args.action=="transition":
        root,pin,action=args.params
        transition(Path(root),pin,action)
    else:
        root,pin,generation,mode=args.params
        if args.action=="broker":broker(Path(root),pin,int(generation),mode)
        else:
            from deployment.phase21_process_isolation import identity,deny_file
            identity(os.getpid(),BROKER_UID)
            token=bundle(Path(root),int(generation))/"gateway.token"
            read_token(token,BROKER_UID)
            deny_file(token,writing=True)
            deny_file(bundle(Path(root),int(generation))/"backend.key",writing=True)

if __name__=="__main__":
    main()
