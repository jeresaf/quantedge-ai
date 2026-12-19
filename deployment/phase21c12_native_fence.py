"""Disposable native auth-mount retirement and independent destination issuance.

The inherited single-machine C11 cutover is followed by actual OpenBao auth
mount disablement. The new destination UID creates independent private keys;
root remains the trusted fixture supervisor and Bao administrator.
"""
import argparse
from contextlib import contextmanager
import http.client
import os
from pathlib import Path
import pwd
import grp
import secrets
import select
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import traceback

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_gate as g
from deployment import phase21c4_qualification as q4
from deployment import phase21c6_openbao as c6
from deployment import phase21c7_recovery as c7
from deployment import phase21c9_protected as c9
from deployment import phase21c10_migration as c10
from deployment import phase21c11_cutover as c11
def call(*args,**kwargs):
    from deployment.phase21_openbao_fixture import call as native_call
    return native_call(*args,**kwargs)

require=b.require
MODULE="deployment.phase21c12_native_fence"
DEST_UID=11224
PORT=18353
SOURCE="cert"
TARGET="qe-destination"
ROLES=("gateway","custodian","auditor")
PHASES=("INTENT","SOURCE_RETIRED","DESTINATION_AUTHORIZED")
ANCHOR_FIELDS=("classification","cutover_epoch_pin","migration_stage_pin","checkpoint_pin","binding_sha256",
               "authority_pin","source_mount","destination_mount","destination_uid","destination_backend_pins",
               "destination_front_server_pin","front_role_pins","front_crl_pin")
ROW_FIELDS=("classification","anchor_pin","sequence","phase","previous","source_mount_present",
            "destination_mount_present","activation_authorized")
SOURCE_PATHS=(*c11.SOURCE_PATHS,"deployment/phase21c12_native_fence.py")
CASES=(
 "distinct_unused_destination_broker_uid",
 "destination_generates_private_keys_and_csrs",
 "new_backend_certificates_exact_distinct_keys",
 "new_destination_keys_denied_to_old_principals",
 "anchored_signed_retirement_intent",
 "source_mount_initially_active",
 "known_source_role_credentials_native_live",
 "extra_source_role_tokens_native_live",
 "new_broker_before_retirement_denied",
 "disable_child_exits_after_native_commit",
 "source_mount_absent_before_receipt",
 "known_source_bearers_denied_direct",
 "extra_minted_source_bearers_denied_direct",
 "old_source_login_mount_denied",
 "actual_source_uid_direct_bypass_denied",
 "previous_destination_broker_fails_closed",
 "source_retirement_reconciled_without_reenable",
 "retirement_record_exact_replay",
 "premature_destination_authorization_denied",
 "separate_destination_auth_mount_created",
 "wrong_source_cert_login_new_mount_denied",
 "retired_source_bearer_with_new_tls_denied",
 "destination_start_without_activation_denied",
 "signed_destination_activation_exact",
 "destination_actual_gateway_read",
 "destination_actual_auditor_metadata",
 "destination_wrong_role_denied",
 "destination_stale_cas_denied",
 "destination_native_cas_commit",
 "destination_old_front_tls_denied",
 "old_source_direct_write_denied_after_activation",
 "old_source_direct_read_denied_after_activation",
 "stale_signed_intent_prevents_restart",
 "destination_tokens_revoked_before_restart",
 "native_restart_preserves_source_mount_absence",
 "native_restart_preserves_destination_mount",
 "old_source_and_extra_bearers_denied_after_restart",
 "destination_restart_fresh_native_logins",
 "source_relogin_still_denied_after_restart",
 "destination_exact_committed_version",
 "signed_cutover_and_rotation_checkpoint_unchanged",
 "no_private_material_in_public_native_fence"
)

def pin(value):return g.pin(value) and value!=o.ZERO

def public(root,name):return root/"public"/("c12-"+name)
def home(root):return root/"destination-native"
def journal(root):return public(root,"journal.json")
def role_name(role):
    require(role in ROLES,"unknown role")
    return "qe-c12-"+role

def validate_anchor(a):
    require(type(a) is dict and set(a)==set(ANCHOR_FIELDS),"anchor schema")
    require(a["classification"]=="QE21C12_NATIVE_RETIREMENT_ANCHOR_V1" and a["source_mount"]==SOURCE
            and a["destination_mount"]==TARGET and type(a["destination_uid"]) is int and a["destination_uid"]==DEST_UID,"anchor scope")
    for key in ("destination_backend_pins","front_role_pins"):
        require(type(a[key]) is dict and set(a[key])==set(ROLES),"role pin inventory")
    pins=[a[k] for k in ANCHOR_FIELDS if k.endswith("_pin") or k.endswith("_sha256")]
    pins+=list(a["destination_backend_pins"].values())+list(a["front_role_pins"].values())
    require(all(pin(x) for x in pins) and len(set(pins))==len(pins),"anchor pins")
    return a

def anchor_pin(a):return b.sha(b.encoded(a))

def row_body(a,seq,previous):
    require(type(seq) is int and seq in (1,2,3) and g.pin(previous) and (seq==1)==(previous==o.ZERO),"retirement sequence")
    return {"classification":"QE21C12_SIGNED_NATIVE_FENCE_V1","anchor_pin":anchor_pin(a),
            "sequence":seq,"phase":PHASES[seq-1],"previous":previous,
            "source_mount_present":seq==1,"destination_mount_present":seq==3,"activation_authorized":seq==3}

def chain_check(a,pub,rows):
    require(type(rows) is list and 1<=len(rows)<=3,"retirement journal length")
    prev=o.ZERO
    for i,row in enumerate(rows,1):
        c10.checked(pub,row,ROW_FIELDS,row_body(a,i,prev));prev=row["sha256"]
    return rows[-1]

def decide(a,pub,sign,rows,seq,prev,observed):
    require(type(seq) is int and seq in (1,2,3) and type(observed) is list and len(observed)==2
            and all(type(x) is bool for x in observed),"transition inputs")
    desired=row_body(a,seq,prev)
    require(observed==[desired["source_mount_present"],desired["destination_mount_present"]],"native mount observations disagree")
    if rows:
        last=chain_check(a,pub,rows)
        if seq==len(rows) and last["previous"]==prev:return rows
        require(seq==len(rows)+1 and prev==last["sha256"],"nonmonotonic native fence")
    else:require(seq==1 and prev==o.ZERO,"native fence genesis")
    return [*rows,sign(desired)]

def read_config(root):
    a=validate_anchor(g.strict(c11.trusted_public(public(root,"anchor.json"))))
    old=c11.public(root,"fence.pem")
    require(b.sha(c11.trusted_public(old,8192))==a["authority_pin"],"authority pin mismatch")
    prior,_,_,protocol=c11.config(root)
    require(a["migration_stage_pin"]==protocol["stage"]["sha256"] and a["checkpoint_pin"]==prior["checkpoint_pin"]
            and a["binding_sha256"]==prior["binding_sha256"],"prior migration scope")
    floor=c11.load_floor(root)
    require(floor=={"epoch":3,"pin":a["cutover_epoch_pin"]},"prior cutover floor mismatch")
    return a,old

def read_chain(root):
    a,pub=read_config(root)
    rows=g.strict(c11.trusted_public(journal(root)))
    chain_check(a,pub,rows)
    return a,pub,rows

def sign_transition(root,obj):
    a,pub=read_config(root)
    require(set(obj)=={"sequence","previous","observed"},"transition schema")
    rows=g.strict(c11.trusted_public(journal(root))) if journal(root).exists() else []
    return decide(a,pub,lambda body:o.signed(c11.fence_dir(root),body),rows,obj["sequence"],obj["previous"],obj["observed"])

def native_mounts(ctx,admin):
    status,obj=call(ctx,"GET","/sys/auth",admin)
    require(status==200 and type(obj.get("data")) is dict,"native auth inventory unavailable")
    mounts=obj["data"]
    for name in (SOURCE,TARGET):
        if name+"/" in mounts:require(mounts[name+"/"]["type"]=="cert","unexpected auth mount type")
    return [SOURCE+"/" in mounts,TARGET+"/" in mounts]

def keyfile(root,name):
    path=home(root)/(name+".key");st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==DEST_UID and stat.S_IMODE(st.st_mode)==0o600,"destination private key boundary")
    return path

def init_keys(root):
    for role in ROLES:
        c9.run_ssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+role_name(role),
                   "-keyout",home(root)/(role+".key"),"-out",home(root)/(role+".csr"))
        (home(root)/(role+".key")).chmod(0o600)
    c9.run_ssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=qe-c12-destination",
            "-addext","subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout",home(root)/"front.key","-out",home(root)/"front.pem")
    (home(root)/"front.key").chmod(0o600)

def native_context(root,role):
    from deployment.phase21_transport_identity import client_context
    cert=public(root,role+".pem");key=keyfile(root,role)
    ctx=client_context(root/"public"/"backend.pem");ctx.load_cert_chain(cert,key)
    return ctx

def login(root,role,ctx):
    status,obj=call(ctx,"POST","/auth/"+TARGET+"/login",data={"name":role_name(role)})
    require(status==200,"destination native auth refused")
    auth=obj["auth"]
    require(auth["policies"]==["qe-"+role] and auth.get("token_policies",auth["policies"])==["qe-"+role]
            and 0<auth["lease_duration"]<=300,"destination native role mismatch")
    return c9.token(auth["client_token"].encode("ascii"))

def exact_public_material(root,a):
    for role in ROLES:
        require(c9.cert_pin(c11.trusted_public(public(root,role+".pem")))==a["destination_backend_pins"][role],"backend leaf mismatch")
        require(c9.cert_pin(c11.trusted_public(public(root,"front-"+role+".pem")))==a["front_role_pins"][role],"front leaf mismatch")
    require(c9.cert_pin(c11.trusted_public(public(root,"front-server.pem")))==a["destination_front_server_pin"],"front server pin mismatch")
    require(b.sha(c11.trusted_public(public(root,"front.crl")))==a["front_crl_pin"],"front CRL mismatch")

def active_record(root):
    a,pub,rows=read_chain(root)
    require(len(rows)==3 and chain_check(a,pub,rows)["activation_authorized"] is True,"destination not authorized")
    # Root-protected separate final pin; an older signed journal cannot admit.
    floor=g.strict(c11.trusted_public(public(root,"active-pin.json")))
    require(floor=={"pin":rows[-1]["sha256"]},"native fence floor mismatch")
    exact_public_material(root,a)
    return a,rows[-1]

class Gate:
    def __init__(self,root,a,last):self.root=root;self.a=a;self.last=last
    @contextmanager
    def admission(self,expected=None):
        with o.locked(c11.lockfile(self.root),shared=True):
            active=None
            try:
                a,last=active_record(self.root)
                require(a==self.a and last==self.last and expected==a,"native fence changed")
                active=a
            except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):pass
            yield active

def gateway_guard(ctx,token):
    status,obj=call(ctx,"GET",c6.DATA,token)
    return status==200 and obj["data"]["metadata"]["version"] in (3,4) and call(ctx,"GET",c6.META,token)[0]==403

def broker(root):
    from deployment.phase21_transport_identity import FrontServer,Handler
    with o.locked(c11.lockfile(root),shared=True):
        a,last=active_record(root)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=tls.maximum_version=ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(public(root,"front-server.pem"),keyfile(root,"front"))
        ca=root/"public"/"front-ca.pem"
        crl=c11.trusted_public(public(root,"front.crl"))
        c9.run_ssl("crl","-CAfile",ca,"-verify","-noout",raw=crl)
        with c9.memory_file(ca.read_bytes()+crl) as path:tls.load_verify_locations(cafile=path)
        tls.verify_mode=ssl.CERT_REQUIRED;tls.verify_flags|=ssl.VERIFY_CRL_CHECK_LEAF
        require(tls.cert_store_stats()["crl"]==1,"missing signed front revocation list")
        upstream={}
        for role in ROLES:
            ctx=native_context(root,role);upstream[role]=(ctx,login(root,role,ctx))
        require(len({x[1] for x in upstream.values()})==3,"non-distinct native tokens")
        require(gateway_guard(*upstream["gateway"]),"destination gateway denied")
        require(call(upstream["custodian"][0],"GET",c6.DATA,upstream["custodian"][1])[0]==403,
                "custodian read privilege broadened")
        require(call(upstream["auditor"][0],"GET",c6.META,upstream["auditor"][1])[0]==200 and
                call(upstream["auditor"][0],"GET",c6.DATA,upstream["auditor"][1])[0]==403,"auditor privilege broadened")
    pins={a["front_role_pins"][role]:role for role in ROLES}
    with FrontServer(("127.0.0.1",PORT),Handler) as server:
        server.audit_path=home(root)/"front-audit.jsonl"
        server.tls=tls;server.pins=pins;server.upstream=upstream;server.decisions=[]
        server.rotation_gate=Gate(root,a,last);server.rotation_binding=a
        expected_pins=dict(pins);expected_upstream=dict(upstream)
        def guard(active):
            try:return active==a and server.tls is tls and server.pins==expected_pins and server.upstream==expected_upstream and gateway_guard(*upstream["gateway"])
            except (OSError,ValueError,KeyError,TypeError,http.client.HTTPException):return False
        server.rotation_material_matches=guard
        print("READY",flush=True);server.serve_forever()

def request(ctx,method,path,body=None):
    from quantedge.experiment_registry import canonical
    import json
    conn=http.client.HTTPSConnection("127.0.0.1",PORT,context=ctx,timeout=8)
    try:
        conn.request(method,path,None if body is None else canonical(body).encode(),{"Content-Type":"application/json"})
        r=conn.getresponse();raw=r.read(65537);require(len(raw)<=65536,"response bound")
        return r.status,json.loads(raw) if raw else {}
    finally:conn.close()

def child(action,root,params):
    from deployment.phase21_process_isolation import identity,deny_file,deny_directory
    from deployment.phase21_transport_identity import client_context
    q4.isolated()
    if action=="sign":identity(os.getpid(),c11.FENCE_UID);c10.output(sign_transition(root,c10.input_obj()))
    elif action=="init":identity(os.getpid(),DEST_UID);init_keys(root)
    elif action=="broker":identity(os.getpid(),DEST_UID);broker(root)
    elif action=="deny-keys":
        identity(os.getpid(),int(params[0]));deny_directory(home(root))
        for role in (*ROLES,"front"):deny_file(home(root)/(role+".key"))
    elif action=="old-bearer-new-tls":
        identity(os.getpid(),DEST_UID);obj=c10.input_obj();ctx=native_context(root,"gateway")
        require(call(ctx,"GET",c6.DATA,obj["token"])[0]==403,"old token admitted with new TLS")
    elif action=="source-bypass":
        identity(os.getpid(),c7.BROKER_UID);obj=c10.input_obj()
        ctx=client_context(root/"public"/"backend.pem")
        with c9.memory_file(c9.decode(obj["cert"])) as cp,c9.memory_file(c9.decode(obj["key"])) as kp:ctx.load_cert_chain(cp,kp)
        require(call(ctx,"GET",c6.DATA,obj["token"])[0]==403,"source direct bypass admitted")
    elif action=="disable-crash":
        require(os.geteuid()==0,"fixture supervisor required")
        a,_,rows=read_chain(root);require(len(rows)==1,"not retirement intent")
        obj=c10.input_obj()
        ctx=client_context(root/"public"/"backend.pem")
        # Trusted root sends the already-issued fixture admin identity via
        # memory descriptors, never argv or environment.
        with c9.memory_file(c9.decode(obj["cert"])) as cp,c9.memory_file(c9.decode(obj["key"])) as kp:ctx.load_cert_chain(cp,kp)
        require(native_mounts(ctx,obj["admin"])==[True,False],"not exact source mount state")
        status,_=call(ctx,"DELETE","/sys/auth/"+SOURCE,obj["admin"])
        require(status in (200,204) and native_mounts(ctx,obj["admin"])==[False,False],"source disable not committed")
        os._exit(97)
    else:raise ValueError("unknown fixture action")

def source_hashes():
    base=Path(__file__).resolve().parents[1]
    return {p:b.sha((base/p).read_bytes()) for p in SOURCE_PATHS}

def records_check(parent,records):
    require(set(records)=={"anchor","chain","active_pin"},"native fence records inventory")
    a=validate_anchor(records["anchor"]);p=parent["protocol"]
    require(a["cutover_epoch_pin"]==p["chain"][-1]["sha256"] and a["migration_stage_pin"]==p["anchor"]["stage_pin"]
            and a["checkpoint_pin"]==parent["checkpoint_pin"] and a["binding_sha256"]==parent["replacement_binding_sha256"]
            and a["authority_pin"]==p["anchor"]["fence_public_pin"],"parent fence mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        pub=Path(tmp)/"fence.pem";pub.write_text(p["fence_public_key"])
        require(b.sha(o.regular(pub,8192))==a["authority_pin"],"authority pin")
        rows=records["chain"];last=chain_check(a,pub,rows)
        require(len(rows)==3 and last["activation_authorized"] and records["active_pin"]==last["sha256"],"final native activation")
    return records

def receipt(commit,parent,rows,records):
    require(rows==list(CASES),"incomplete native retirement qualification")
    records_check(parent,records)
    return b.seal({"classification":"PHASE21C12_NATIVE_AUTH_MOUNT_RETIREMENT_FIXTURE_ONLY",
        "candidate_commit":commit,"source_sha256":source_hashes(),"case_count":len(rows),"cases":rows,
        "baseline_c11":parent,"baseline_c11_case_count":parent["case_count"],
        **{k:parent[k] for k in ("baseline_c10_case_count","baseline_c9_case_count","baseline_c8_case_count","baseline_c7_case_count",
                                  "trust_pin","checkpoint_pin","initial_binding_sha256","replacement_binding_sha256","public_archive_sha256")},
        "protocol":records,"destination_native_uid":DEST_UID,"actual_source_auth_mount_disabled":True,
        "actual_known_and_extra_source_tokens_denied":True,"actual_direct_source_uid_bypass_denied":True,
        "actual_new_destination_auth_mount":True,"actual_distinct_uid_destination_key_generation":True,
        "actual_destination_native_cas_commit":True,"actual_native_restart_and_reconciliation":True,
        "actual_destination_token_accessor_revocation":True,"actual_source_mount_disable_interruption":True,
        "actual_physical_cross_host_transfer":False,"provider_side_token_fencing":False,
        "independent_admin_or_hardware_custody":False,"native_admin_root_fixture_trusted":True,
        "destination_native_private_keys_on_private_fixture_files":True,"production_disaster_recovery":False,
        "actual_c1_c2_vm_acceptance":False,"independent_execution_attestation":False,**b.AUTHORITY})

def verify(report,commit,report_pin,archive):
    b.candidate(commit);require(b.sha(b.encoded(report))==report_pin,"external report pin")
    parent=report["baseline_c11"];c11.verify(parent,commit,b.sha(b.encoded(parent)),archive)
    require(b.encoded(receipt(commit,parent,list(CASES),report["protocol"]))==b.encoded(report),"native retirement report/source/scope")
    return b.seal({"classification":"PHASE21C12_PINNED_NATIVE_AUTH_MOUNT_RETIREMENT_VERIFIED_ONLY",
        "candidate_commit":commit,"report_pin":report_pin,"case_count":len(CASES),"baseline_c11_cases":len(c11.CASES),
        "baseline_c10_cases":len(c10.CASES),"baseline_c9_cases":len(c9.CASES),"baseline_c8_cases":len(c9.c8.CASES),
        "baseline_c7_cases":len(c7.CASES),"public_archive_sha256":parent["public_archive_sha256"],
        "activation_pin":report["protocol"]["active_pin"],"actual_physical_cross_host_transfer":False,
        "provider_side_token_fencing":False,"production_disaster_recovery":False,**b.AUTHORITY})

class Recovery(c11.Recovery):
    def __init__(self):
        super().__init__();self.native_fence_rows=[];self.native_fence_records=None;self.native_broker=None
    def check_fence(self,name,condition=True):
        require(condition and len(self.native_fence_rows)<len(CASES) and CASES[len(self.native_fence_rows)]==name,
                "C12 case failed: "+name)
        self.native_fence_rows.append(name)
    def command_native(self,uid,action,*params):
        command=[sys.executable,"-B","-m",MODULE,action,str(self.root),*map(str,params)]
        if uid!=0:
            command=["/usr/bin/setpriv",f"--reuid={uid}",f"--regid={uid}","--clear-groups",
                     "--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all","--no-new-privs","--",*command]
        return command,dict(q4.ENV,PYTHONPATH=str(self.f.source),HOME=str(home(self.root)))
    def run_native(self,uid,action,*params,obj=None,expected=0):
        cmd,env=self.command_native(uid,action,*params)
        r=subprocess.run(cmd,env=env,cwd=self.f.source,umask=0o077,input=None if obj is None else b.encoded(obj),
                         capture_output=True,timeout=40)
        require(r.returncode==expected,"C12 "+action+" exit "+str(r.returncode)+" "+r.stderr.decode("ascii",errors="replace")[-300:])
        return g.strict(r.stdout) if r.stdout else None
    def start_native_broker(self,expected=None):
        if expected is not None:self.run_native(DEST_UID,"broker",expected=expected);return
        require(self.native_broker is None,"destination broker already live")
        cmd,env=self.command_native(DEST_UID,"broker")
        p=subprocess.Popen(cmd,env=env,cwd=self.f.source,umask=0o077,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.native_broker=p;self.children.append(p);self.ready(p,"C12 destination")
    def stop_native_broker(self):
        p=self.native_broker;require(p is not None and p.poll() is None,"destination broker not live")
        p.kill();require(p.wait(timeout=5)==-signal.SIGKILL,"C12 broker kill missing")
        self.native_broker=None
    def exercise(self,checkpoint,binding,proxy,admin,old_token,new_token,old_back,new_back,other_back,
                 old_front,new_front,custodian,auditor,v1,v2,serial,private):
        super().exercise(checkpoint,binding,proxy,admin,old_token,new_token,old_back,new_back,other_back,
                         old_front,new_front,custodian,auditor,v1,v2,serial,private)
        from deployment.phase21_process_isolation import proc_status
        from deployment.phase21_transport_identity import client_context
        root=self.root;run=self.run_native;check=self.check_fence
        require(DEST_UID not in {c9.KEY_UID,c10.AUTH_UID,c10.DEST_UID,c11.FENCE_UID,c7.BROKER_UID,c7.BAO_UID,*self.f.uids.values()},"destination UID collision")
        for lookup in (pwd.getpwuid,grp.getgrgid):
            try:lookup(DEST_UID)
            except KeyError:pass
            else:raise ValueError("destination UID assigned")
        for proc in Path("/proc").iterdir():
            if proc.name.isdigit():
                try:s=proc_status(int(proc.name))
                except FileNotFoundError:continue
                require(DEST_UID not in map(int,s["Uid"].split()+s["Gid"].split()),"destination UID in use")
        d=home(root);d.mkdir(mode=0o700);os.chown(d,DEST_UID,DEST_UID)
        check("distinct_unused_destination_broker_uid")
        run(DEST_UID,"init")
        check("destination_generates_private_keys_and_csrs",all((d/(role+".key")).stat().st_uid==DEST_UID
             and (d/(role+".csr")).is_file() for role in ROLES))
        def pub(name,raw):
            p=public(root,name);b.write_new(p,raw);p.chmod(0o444);return p
        def replace_pub(path,raw):
            tmp=path.with_name("."+path.name+".pending")
            fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as handle:handle.write(raw);handle.flush();os.fsync(handle.fileno())
            tmp.chmod(0o444);os.replace(tmp,path)
            fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        backdir=self.issuer/"backend-ids"
        ext=self.issuer/"c12-client.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
        dest_pins={}
        for i,role in enumerate(ROLES,1):
            csr=d/(role+".csr");newcert=self.issuer/("c12-"+role+".pem")
            c9.run_ssl("req","-in",csr,"-verify","-noout")
            c9.run_ssl("x509","-req","-in",csr,"-CA",backdir/"ca.pem","-CAkey",backdir/"ca.key",
                       "-set_serial",str(0xc1200+i),"-days","1","-sha256","-extfile",ext,"-out",newcert)
            c9.run_ssl("verify","-purpose","sslclient","-CAfile",backdir/"ca.pem",newcert)
            p=pub(role+".pem",newcert.read_bytes());dest_pins[role]=c9.cert_pin(p.read_bytes())
        old_certs={"gateway":new_back[1],"custodian":backdir/"custodian.pem","auditor":other_back[1]}
        old_contexts={"gateway":new_back[0],"auditor":other_back[0]}
        old_contexts["custodian"]=client_context(root/"public"/"backend.pem")
        old_contexts["custodian"].load_cert_chain(old_certs["custodian"],old_certs["custodian"].with_suffix(".key"))
        old_pins={c9.cert_pin(p.read_bytes()) for p in old_certs.values()}
        old_keys={c9.run_ssl("x509","-in",p,"-pubkey","-noout").stdout for p in old_certs.values()}
        new_keys={role:c9.run_ssl("x509","-in",public(root,role+".pem"),"-pubkey","-noout").stdout for role in ROLES}
        check("new_backend_certificates_exact_distinct_keys",len(set(dest_pins.values())|old_pins)==6
              and len(set(new_keys.values())|old_keys)==6 and all(new_keys[role]==
              c9.run_ssl("req","-in",d/(role+".csr"),"-pubkey","-noout").stdout for role in ROLES))
        for uid in (c7.BROKER_UID,c10.DEST_UID,c9.KEY_UID,c11.FENCE_UID):
            run(uid,"deny-keys",uid)
        check("new_destination_keys_denied_to_old_principals")
        front_cert=pub("front-server.pem",(d/"front.pem").read_bytes())
        front_clients={"gateway":new_front[1],"custodian":custodian[1],"auditor":auditor[1]}
        front_pins={}
        for role,p in front_clients.items():
            pp=pub("front-"+role+".pem",p.read_bytes());front_pins[role]=c9.cert_pin(pp.read_bytes())
        crl=pub("front.crl",(self.issuer/"front-issuer"/"revocations.pem").read_bytes())
        a=validate_anchor({"classification":"QE21C12_NATIVE_RETIREMENT_ANCHOR_V1",
            "cutover_epoch_pin":self.cutover_records["chain"][-1]["sha256"],"migration_stage_pin":self.cutover_records["anchor"]["stage_pin"],
            "checkpoint_pin":checkpoint,"binding_sha256":binding,"authority_pin":self.cutover_records["anchor"]["fence_public_pin"],
            "source_mount":SOURCE,"destination_mount":TARGET,"destination_uid":DEST_UID,"destination_backend_pins":dest_pins,
            "destination_front_server_pin":c9.cert_pin(front_cert.read_bytes()),"front_role_pins":front_pins,"front_crl_pin":b.sha(crl.read_bytes())})
        pub("anchor.json",b.encoded(a))
        def observe():return native_mounts(self.admin_ctx,admin)
        def sign(seq,prev,observed,expected=0):
            return run(c11.FENCE_UID,"sign",obj={"sequence":seq,"previous":prev,"observed":observed},expected=expected)
        def commit_seq(seq,prev,observed):
            require(observe()==observed,"native state changed before signed publication")
            with o.locked(c11.lockfile(root)):
                rows=sign(seq,prev,observed)
                require(observe()==observed,"native state changed during signed publication")
                replace_pub(journal(root),b.encoded(rows))
            return rows
        rows1=commit_seq(1,o.ZERO,[True,False])
        check("anchored_signed_retirement_intent",read_chain(root)[2]==rows1)
        check("source_mount_initially_active",observe()==[True,False])
        source_tokens={"gateway":new_token,"custodian":private[2],"auditor":private[3]}
        # These positions are inherited fixture issuance order. Verify each
        # actual role via direct native behavior before treating it as a source token.
        paths={"gateway":c6.DATA,"custodian":c6.DATA,"auditor":c6.META}
        def direct(role,token,ctx=None,write_cas=2):
            ctx=ctx or old_contexts[role]
            if role=="custodian":
                return call(ctx,"POST",c6.DATA,token,{"options":{"cas":write_cas},"data":{"fixture":v1}})[0]
            return call(ctx,"GET",paths[role],token)[0]
        def live(tokens):return all(direct(role,t)==(400 if role=="custodian" else 200) for role,t in tokens.items())
        def denied(tokens):return all(direct(role,t)==403 for role,t in tokens.items())
        check("known_source_role_credentials_native_live",live(source_tokens))
        source_names={"gateway":"qe-gateway-new","custodian":"qe-custodian","auditor":"qe-auditor"}
        extra={}
        for role in ROLES:
            status,obj=call(old_contexts[role],"POST","/auth/"+SOURCE+"/login",data={"name":source_names[role]})
            require(status==200 and obj["auth"]["policies"]==["qe-"+role],"extra source login failed")
            extra[role]=obj["auth"]["client_token"];private.append(extra[role])
        check("extra_source_role_tokens_native_live",len(set(extra.values())|set(source_tokens.values()))==6 and live(extra))
        self.start_native_broker(expected=1);check("new_broker_before_retirement_denied")
        admin_cert=backdir/"unregistered.pem"
        run(0,"disable-crash",obj={"admin":admin,"cert":c9.encode(admin_cert.read_bytes()),
             "key":c9.encode(admin_cert.with_suffix(".key").read_bytes())},expected=97)
        check("disable_child_exits_after_native_commit")
        check("source_mount_absent_before_receipt",observe()==[False,False] and read_chain(root)[2]==rows1)
        check("known_source_bearers_denied_direct",denied(source_tokens))
        check("extra_minted_source_bearers_denied_direct",denied(extra))
        def old_login(mount):
            return all(call(old_contexts[role],"POST","/auth/"+mount+"/login",
                       data={"name":source_names[role] if mount==SOURCE else role_name(role)})[0] in (400,403,404) for role in ROLES)
        check("old_source_login_mount_denied",old_login(SOURCE))
        run(c7.BROKER_UID,"source-bypass",obj={"cert":c9.encode(new_back[1].read_bytes()),
            "key":c9.encode(new_back[1].with_suffix(".key").read_bytes()),"token":new_token})
        check("actual_source_uid_direct_bypass_denied")
        check("previous_destination_broker_fails_closed",c11.request(new_front[0],"destination","GET",c6.DATA)==(503,{"error":"rotation unavailable"}))
        self.kill_cutover("destination")
        rows2=commit_seq(2,rows1[-1]["sha256"],[False,False])
        check("source_retirement_reconciled_without_reenable",observe()==[False,False] and read_chain(root)[2]==rows2)
        check("retirement_record_exact_replay",sign(2,rows1[-1]["sha256"],[False,False])==rows2)
        sign(3,rows2[-1]["sha256"],[False,False],expected=1);check("premature_destination_authorization_denied")
        self.api("POST","/sys/auth/"+TARGET,admin,{"type":"cert"})
        for role in ROLES:
            self.api("POST","/auth/"+TARGET+"/certs/"+role_name(role),admin,
                {"certificate":public(root,role+".pem").read_text(),"allowed_common_names":[role_name(role)],
                 "token_policies":["qe-"+role],"token_no_default_policy":True,"token_ttl":"300s","token_max_ttl":"300s",
                 "token_explicit_max_ttl":"300s","token_type":"service","token_bound_cidrs":["127.0.0.1/32"]})
        check("separate_destination_auth_mount_created",observe()==[False,True])
        check("wrong_source_cert_login_new_mount_denied",old_login(TARGET))
        run(DEST_UID,"old-bearer-new-tls",obj={"token":new_token});check("retired_source_bearer_with_new_tls_denied")
        self.start_native_broker(expected=1);check("destination_start_without_activation_denied")
        rows3=commit_seq(3,rows2[-1]["sha256"],[False,True])
        pub("active-pin.json",b.encoded({"pin":rows3[-1]["sha256"]}))
        check("signed_destination_activation_exact",active_record(root)[1]==rows3[-1])
        log=d/"front-audit.jsonl";log.touch(mode=0o600);os.chown(log,DEST_UID,DEST_UID)
        contexts={}
        for role,p in front_clients.items():
            ctx=client_context(front_cert);ctx.load_cert_chain(p,p.with_suffix(".key"));contexts[role]=ctx
        retired_ctx=client_context(front_cert);retired_ctx.load_cert_chain(old_front[1],old_front[1].with_suffix(".key"))
        self.start_native_broker()
        current=self.api("GET",c6.DATA,admin,want=(200,))["data"]
        require(current["metadata"]["version"]==3,"unexpected pre-C12 version")
        v3=current["data"]["fixture"]
        def read(version,value):return request(contexts["gateway"],"GET",c6.DATA)==(200,{"version":version,"fixture":value})
        check("destination_actual_gateway_read",read(3,v3))
        check("destination_actual_auditor_metadata",request(contexts["auditor"],"GET",c6.META)==(200,{"version":3}))
        check("destination_wrong_role_denied",request(contexts["gateway"],"GET",c6.META)==(403,{"error":"denied"}))
        check("destination_stale_cas_denied",request(contexts["custodian"],"POST",c6.DATA,{"cas":2,"fixture":v1})==(400,{"error":"upstream denied"}))
        v4="fabricated-"+secrets.token_hex(24);private.append(v4)
        check("destination_native_cas_commit",request(contexts["custodian"],"POST",c6.DATA,{"cas":3,"fixture":v4})==(200,{"version":4}) and read(4,v4))
        try:request(retired_ctx,"GET",c6.DATA)
        except c6.TLS_FAILURES:check("destination_old_front_tls_denied")
        else:raise ValueError("retired frontend certificate admitted")
        check("old_source_direct_write_denied_after_activation",direct("custodian",source_tokens["custodian"],write_cas=4)==403)
        check("old_source_direct_read_denied_after_activation",direct("gateway",source_tokens["gateway"])==403)
        self.stop_native_broker()
        replace_pub(journal(root),b.encoded(rows1));self.start_native_broker(expected=1)
        replace_pub(journal(root),b.encoded(rows3))
        check("stale_signed_intent_prevents_restart",active_record(root)[1]==rows3[-1])
        # Enumerate native accessors, select only this destination mount and
        # revoke exactly those before the authorized restart. No bearer export.
        def accessors():
            return self.api("LIST","/auth/token/accessors",admin,want=(200,))["data"]["keys"]
        def destination_accessors():
            found=[]
            for accessor in accessors():
                obj=self.api("POST","/auth/token/lookup-accessor",admin,{"accessor":accessor},want=(200,))["data"]
                if obj["path"]=="auth/"+TARGET+"/login":found.append(accessor)
            return found
        dest_accessors=destination_accessors()
        require(len(dest_accessors)==3,"destination accessor inventory mismatch")
        for accessor in dest_accessors:
            self.api("POST","/auth/token/revoke-accessor",admin,{"accessor":accessor})
        check("destination_tokens_revoked_before_restart",not set(dest_accessors).intersection(accessors()))
        self.stop();self.start();self.unseal_existing()
        check("native_restart_preserves_source_mount_absence",observe()[0] is False)
        check("native_restart_preserves_destination_mount",observe()==[False,True])
        check("old_source_and_extra_bearers_denied_after_restart",denied(source_tokens) and denied(extra))
        self.start_native_broker()
        fresh_accessors=destination_accessors()
        check("destination_restart_fresh_native_logins",len(fresh_accessors)==3 and not set(fresh_accessors)&set(dest_accessors)
              and read(4,v4) and request(contexts["auditor"],"GET",c6.META)==(200,{"version":4}))
        check("source_relogin_still_denied_after_restart",old_login(SOURCE) and old_login(TARGET))
        final=self.api("GET",c6.DATA,admin,want=(200,))["data"]
        check("destination_exact_committed_version",final["data"]=={"fixture":v4} and final["metadata"]["version"]==4)
        check("signed_cutover_and_rotation_checkpoint_unchanged",c11.load_floor(root)==self.cutover_records["floor"] and self.f.checkpoint()["sha256"]==checkpoint)
        self.native_fence_records={"anchor":a,"chain":rows3,"active_pin":rows3[-1]["sha256"]}
        data=b.encoded(self.native_fence_records)+log.read_bytes()
        check("no_private_material_in_public_native_fence",all(x.encode() not in data for x in [*private,*dest_accessors,*fresh_accessors]) and b"PRIVATE KEY" not in data)
    def receipt(self,commit,baseline,initial,replacement,trust,checkpoint,archive_pin):
        parent=super().receipt(commit,baseline,initial,replacement,trust,checkpoint,archive_pin)
        return receipt(commit,parent,self.native_fence_rows,self.native_fence_records)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action");p.add_argument("params",nargs="*")
    p.add_argument("--commit");p.add_argument("--binary",type=Path);p.add_argument("--output",type=Path)
    p.add_argument("--archive",type=Path);p.add_argument("--report",type=Path);p.add_argument("--report-pin")
    args=p.parse_args()
    if args.action=="qualify":
        require(args.binary is not None and not args.output.exists() and not args.archive.exists(),"fresh outputs required")
        r=c7.qualify(args.commit,args.binary,args.output,args.archive,Recovery())
        print(b.canonical({"classification":r["classification"],"case_count":r["case_count"],"baseline_c11":r["baseline_c11_case_count"],
                           "baseline_c10":r["baseline_c10_case_count"],"baseline_c9":r["baseline_c9_case_count"],
                           "baseline_c8":r["baseline_c8_case_count"],"baseline_c7":r["baseline_c7_case_count"]}).decode())
    elif args.action=="verify":
        r=verify(g.strict(o.regular(args.report,c10.MAX)),args.commit,args.report_pin,args.archive)
        b.write_new(args.output,b.encoded(r));print(b.canonical(r).decode())
    else:
        try:child(args.action,Path(args.params[0]),args.params[1:])
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,http.client.HTTPException) as exc:
            frame=traceback.extract_tb(exc.__traceback__)[-1]
            print(f"{args.action}: {type(exc).__name__} at {Path(frame.filename).name}:{frame.lineno}",file=sys.stderr)
            sys.exit(1)

if __name__=="__main__":main()
