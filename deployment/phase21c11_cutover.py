"""Single-machine cooperative fenced native cutover qualification only.

Both actual mTLS broker processes hold a shared kernel lock across admitted
requests. A distinct UID signs the exclusive transition journal. A trusted
root-maintained external floor binds each committed epoch; no distributed
consensus, provider-side fencing, independent host or production admission.
"""
import argparse
from contextlib import contextmanager, ExitStack
import fcntl
import http.client
import os
from pathlib import Path
import pwd
import grp
import secrets
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import traceback

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_gate as g
from deployment import phase21c4_qualification as q4
from deployment import phase21c5_events as e
from deployment import phase21c6_openbao as c6
from deployment import phase21c6_hosted as h6
from deployment import phase21c7_recovery as c7
from deployment import phase21c9_protected as c9
from deployment import phase21c10_migration as c10

require=b.require
MODULE="deployment.phase21c11_cutover"
FENCE_UID=11223
PORTS={"source":18351,"destination":18352}
UIDS={"source":c7.BROKER_UID,"destination":c10.DEST_UID}
PHASES=("SOURCE_ACTIVE","DRAINED","DESTINATION_ACTIVE")
ANCHOR_FIELDS=("classification","migration_anchor_pin","stage_pin","checkpoint_pin","binding_sha256",
               "fence_public_pin","migration_authority_pin","archive_pin","source_uid","destination_uid")
INTENT_FIELDS=("classification","anchor_pin","stage_pin","checkpoint_pin","binding_sha256","epoch_from","epoch_to")
ROW_FIELDS=("classification","anchor_pin","intent_pin","epoch","phase","previous")
SOURCE_PATHS=(*c10.SOURCE_PATHS,"deployment/phase21c11_cutover.py")
CASES=(
 "distinct_fence_authority_uid",
 "authority_private_signing_key_denied_to_brokers",
 "signed_migration_stage_anchor_verified",
 "signed_cutover_intent_verified",
 "source_active_initial_signed_epoch",
 "unfenced_previous_source_stopped",
 "fenced_source_actual_native_read",
 "destination_start_before_drain_denied",
 "direct_activation_without_drain_denied",
 "tampered_intent_denied",
 "exclusive_drain_waits_for_shared_admission",
 "drain_interrupted_before_publication",
 "interrupted_drain_source_still_active",
 "drain_commit_once",
 "floor_lag_denies_source",
 "drain_floor_committed",
 "drained_source_read_denied",
 "drained_source_write_denied",
 "drained_destination_start_denied",
 "exact_drain_replay_idempotent",
 "stale_predecessor_denied",
 "activation_interrupted_before_publication",
 "interrupted_activation_both_denied",
 "destination_activation_committed_once",
 "activation_floor_lag_denies_destination",
 "destination_floor_committed",
 "destination_actual_native_read",
 "source_live_after_cutover_denied",
 "destination_auditor_read",
 "destination_wrong_role_denied",
 "destination_retired_tls_denied",
 "destination_stale_cas_denied",
 "destination_current_cas_write_committed",
 "source_write_after_cutover_denied",
 "fence_service_sigkill_denies_both",
 "fence_service_restart_preserves_destination",
 "valid_signed_stale_journal_denied_by_floor",
 "current_journal_restored_destination_only",
 "stale_source_activation_replay_denied",
 "destination_broker_restart_exact_epoch",
 "source_restart_denied",
 "legacy_c9_restart_denied",
 "native_retired_bearer_still_denied",
 "native_committed_version_exact",
 "signed_checkpoint_unchanged",
 "no_private_material_in_public_cutover"
)

def pin(x):return g.pin(x) and x!=o.ZERO

def public(root,name):return root/"public"/("c11-"+name)

def fence_dir(root):return root/"cutover-authority"

def journal(root):return fence_dir(root)/"journal.json"

def lockfile(root):return public(root,"admission.lock")

def socket_path(root):return root/"cutover-rpc"/"fence.sock"

def trusted_public(path,limit=128*1024):
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o444,"untrusted public fixture file")
    return o.regular(path,limit)

def validate_anchor(a):
    require(type(a) is dict and set(a)==set(ANCHOR_FIELDS),"cutover anchor inventory")
    require(a["classification"]=="QE21C11_CUTOVER_ANCHOR_V1" and
            type(a["source_uid"]) is int and a["source_uid"]==UIDS["source"] and
            type(a["destination_uid"]) is int and a["destination_uid"]==UIDS["destination"],"cutover anchor scope")
    pins=[a[k] for k in ANCHOR_FIELDS if k.endswith("_pin") or k.endswith("_sha256")]
    require(all(pin(x) for x in pins) and len(set(pins))==len(pins),"cutover anchor pins")
    return a

def anchor_pin(a):return b.sha(b.encoded(a))

def intent_body(a):
    return {"classification":"QE21C11_FIXTURE_CUTOVER_INTENT_V1","anchor_pin":anchor_pin(a),
            "stage_pin":a["stage_pin"],"checkpoint_pin":a["checkpoint_pin"],"binding_sha256":a["binding_sha256"],
            "epoch_from":1,"epoch_to":3}

def row_body(a,intent,epoch,previous):
    require(type(epoch) is int and 1<=epoch<=3 and g.pin(previous) and (epoch==1)==(previous==o.ZERO),"fence epoch")
    return {"classification":"QE21C11_SIGNED_FENCE_EPOCH_V1","anchor_pin":anchor_pin(a),"intent_pin":intent["sha256"],
            "epoch":epoch,"phase":PHASES[epoch-1],"previous":previous}

def chain_check(a,intent,pub,rows):
    require(type(rows) is list and 1<=len(rows)<=3,"fence chain length")
    prev=o.ZERO
    for i,row in enumerate(rows,1):
        c10.checked(pub,row,ROW_FIELDS,row_body(a,intent,i,prev));prev=row["sha256"]
    return rows[-1]

def floor_for(row):return {"epoch":row["epoch"],"pin":row["sha256"]}

def floor_exact(row,floor):
    require(type(floor) is dict and set(floor)=={"epoch","pin"} and type(floor["epoch"]) is int and
            floor==floor_for(row),"external monotonic floor mismatch")

def transition_rows(a,intent,pub,sign,rows,target,expected,floor):
    current=chain_check(a,intent,pub,rows)
    require(type(target) is str and target in PHASES and pin(expected),"transition input")
    idx=PHASES.index(target)+1
    # Exact replay of the last commit is recoverable even while floor lags.
    if idx==len(rows) and len(rows)>1 and expected==current["previous"]:
        require(floor in (floor_for(rows[-2]),floor_for(current)),"replay floor mismatch")
        return rows
    floor_exact(current,floor)
    require(idx==len(rows)+1 and expected==current["sha256"],"nonmonotonic fence transition")
    return [*rows,sign(row_body(a,intent,idx,expected))]

def publish_journal(path,raw,crash=False):
    pending=path.with_name(".journal.pending")
    if pending.exists() or pending.is_symlink():
        require(pending.is_file() and not pending.is_symlink(),"unknown pending journal")
        pending.unlink()
    fd=os.open(pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    if crash:os._exit(97)
    os.replace(pending,path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def config(root,with_intent=True):
    a=validate_anchor(g.strict(trusted_public(public(root,"anchor.json"))))
    c10a=c10.anchor(root);pubs=c10.keys(root,c10a)
    protocol=g.strict(trusted_public(public(root,"migration.json")))
    require(set(protocol)=={"anchor","request","export","approval","stage","public_keys"} and protocol["anchor"]==c10a,"migration protocol")
    req,ex,ap,stage=(protocol[k] for k in ("request","export","approval","stage"))
    c10.validate_request(c10a,pubs,req)
    c10.checked(pubs["source"],ex,c10.EXPORT_FIELDS,c10.export_body(c10a,req,ex["ciphertext_sha256"]))
    c10.validate_approval(c10a,pubs,req,ex,ap,ap["sha256"])
    c10.checked(pubs["destination"],stage,c10.STAGE_FIELDS,c10.stage_body(c10a,req,ex,ap))
    require(a["migration_anchor_pin"]==c10.anchor_pin(c10a) and a["stage_pin"]==stage["sha256"] and
            a["checkpoint_pin"]==c10a["checkpoint_pin"] and a["binding_sha256"]==c10a["binding_sha256"] and
            a["migration_authority_pin"]==c10a["authority_pin"],"cutover migration mismatch")
    pub=public(root,"fence.pem")
    require(b.sha(trusted_public(pub,8192))==a["fence_public_pin"],"fence key mismatch")
    if not with_intent:return a,None,pub,protocol
    intent=g.strict(trusted_public(public(root,"intent.json")))
    c10.checked(pubs["authority"],intent,INTENT_FIELDS,intent_body(a))
    return a,intent,pub,protocol

def load_floor(root):return g.strict(trusted_public(public(root,"floor.json"),8192))

def private_chain(root):
    return c10.state_read(journal(root))

def update(root,target,expected,crash=False,intent_override=None):
    a,intent,pub,_=config(root)
    if intent_override is not None:
        c10.checked(c10.public(root,"authority.pem"),intent_override,INTENT_FIELDS,intent_body(a))
        require(intent_override==intent,"unexpected cutover intent")
    with o.locked(lockfile(root)):
        rows=private_chain(root)
        result=transition_rows(a,intent,pub,lambda row:o.signed(fence_dir(root),row),
                               rows,target,expected,load_floor(root))
        if result!=rows:publish_journal(journal(root),b.encoded(result),crash)
        return result

def authority_serve(root):
    a,intent,pub,_=config(root)
    archive=public(root,"checkpoint.zip")
    require(b.sha(trusted_public(archive,2*1024*1024))==a["archive_pin"],"checkpoint archive mismatch")
    # Validate the actual signed public audit chain before serving. The root
    # publishes an exact public archive and externally pinned current checkpoint.
    facts=g.strict(trusted_public(public(root,"audit-facts.json")))
    require(facts["checkpoint_pin"]==a["checkpoint_pin"] and facts["replacement_binding_sha256"]==a["binding_sha256"],"audit facts")
    h6.validate_public(archive,a["archive_pin"],facts)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(socket_path(root)));socket_path(root).chmod(0o666);server.listen(8)
        print("READY",flush=True)
        while True:
            client,_=server.accept()
            with client:
                client.settimeout(5)
                try:
                    req=c9.receive(client)
                    require(type(req) is dict and set(req)=={"role","epoch","nonce"} and req["role"] in UIDS and
                            c9.peer(client)==(UIDS[req["role"]],UIDS[req["role"]]) and
                            type(req["epoch"]) is int and o.hexval(req["nonce"],32),"fence peer/request")
                    # The requester holds the shared lock throughout admission.
                    # Reads are atomic even for an adversarial requester without it.
                    rows=private_chain(root);last=chain_check(a,intent,pub,rows)
                    floor_exact(last,load_floor(root))
                    require(b.sha(trusted_public(archive,2*1024*1024))==a["archive_pin"],"checkpoint archive changed")
                    require(last["epoch"]==req["epoch"] and last["phase"]==req["role"].upper()+"_ACTIVE","fenced role")
                    answer={"ok":True,"nonce":req["nonce"],"chain":rows}
                except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
                    answer={"ok":False}
                try:c9.send(client,answer)
                except OSError:pass

def fence_check(root,role,a,intent,pub):
    req={"role":role,"epoch":1 if role=="source" else 3,"nonce":secrets.token_hex(16)}
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(5);sock.connect(str(socket_path(root)))
        require(c9.peer(sock)==(FENCE_UID,FENCE_UID),"wrong fence peer")
        c9.send(sock,req);ans=c9.receive(sock)
    require(set(ans)=={"ok","nonce","chain"} and ans["ok"] is True and ans["nonce"]==req["nonce"],"fence refused")
    last=chain_check(a,intent,pub,ans["chain"]);floor_exact(last,load_floor(root))
    require(last["epoch"]==req["epoch"] and last["phase"]==role.upper()+"_ACTIVE","fence role mismatch")
    return last

class Gate:
    def __init__(self,root,role,binding=None,source_gate=None):
        self.root=root;self.role=role;self.binding=binding;self.source_gate=source_gate
        self.a,self.intent,self.pub,_=config(root)
    @contextmanager
    def admission(self,expected=None):
        with ExitStack() as stack:
            active=None
            try:
                stack.enter_context(o.locked(lockfile(self.root),shared=True))
                fence_check(self.root,self.role,self.a,self.intent,self.pub)
                if self.binding is not None:
                    require(g.fresh(self.binding,g.clock()) and (expected is None or expected==self.binding)
                            and e.digest(self.binding)==self.a["binding_sha256"],"credential binding unavailable")
                if self.source_gate is not None:
                    value=stack.enter_context(self.source_gate.admission(self.binding))
                    require(value==self.binding,"source rotation audit unavailable")
                active=self.binding if self.binding is not None else {}
            except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
                pass
            yield active

def load_material(root,role,protocol):
    if role=="source":
        ticket=c9.protected_ticket(root)
        raw=o.regular(c7.check_file(c9.protected_file(root),c7.BROKER_UID),c9.LIMIT)
        require(ticket["sha256"]==protocol["anchor"]["source_ticket_pin"] and b.sha(raw)==ticket["envelope_sha256"],"source credential mismatch")
        ans=c9.rpc(root,c9.request_for(ticket,"load",raw));require(ans.get("ok") is True,"source key service refused")
        return c9.payload_files(c9.decode(ans["payload"]),2)
    p=c10.folder(root,"destination")
    with o.locked(p/"migration.lock",shared=True):
        staged=c10.state_read(p/"migration-staged.json")
        require(set(staged)=={"transfer","approval","stage"} and staged["stage"]==protocol["stage"] and staged["approval"]==protocol["approval"],"staged identity mismatch")
        a=c10.anchor(root);pubs=c10.keys(root,a)
        raw=c10.validated_transfer(a,pubs,staged["transfer"])
        c10.validate_approval(a,pubs,staged["transfer"]["request"],staged["transfer"]["export"],staged["approval"],protocol["approval"]["sha256"])
        key=p/"recipient.key";st=key.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid==c10.DEST_UID and stat.S_IMODE(st.st_mode)==0o600,"recipient custody mismatch")
        return c9.payload_files(c9.open_envelope(raw,c10.public(root,"recipient.pem"),key),2)

def broker(root,role):
    from deployment.phase21_transport_identity import FrontServer,Handler
    from deployment.phase21_openbao_fixture import call
    a,intent,pub,protocol=config(root)
    with o.locked(lockfile(root),shared=True):
        fence_check(root,role,a,intent,pub)
        files=load_material(root,role,protocol)
        binding,tls,pins,upstream,retired=c9.material(root,files);del files
        require(e.digest(binding)==a["binding_sha256"],"cutover material mismatch")
    source_gate=None
    if role=="source":
        facts=g.strict(trusted_public(public(root,"audit-facts.json")))
        source_gate=c7.gate_for(root,facts["trust_pin"])
    gate=Gate(root,role,binding,source_gate)
    with FrontServer(("127.0.0.1",PORTS[role]),Handler) as server:
        server.audit_path=(root/"producer"/"front.jsonl" if role=="source" else c10.folder(root,"destination")/"cutover-front.jsonl")
        server.decisions=[];server.tls=tls;server.pins=pins;server.upstream=upstream
        server.rotation_gate=gate;server.rotation_binding=binding
        expected_pins=dict(pins);expected_upstream=dict(upstream)
        def guard(active):
            try:
                if active!=binding or server.tls is not tls or server.pins!=expected_pins or server.upstream!=expected_upstream:return False
                if role=="source":
                    ticket=c9.protected_ticket(root)
                    if ticket["checkpoint_pin"]!=a["checkpoint_pin"] or c9.rpc(root,c9.request_for(ticket))!={"ok":True}:return False
                ctx,bearer=upstream["gateway"]
                if c6.token_digest(bearer)!=binding["token_digest"]:return False
                status,obj=call(ctx,"GET",c6.DATA,bearer)
                return status==200 and obj["data"]["metadata"]["version"] in (2,3) and call(ctx,"GET",c6.META,bearer)[0]==403 and call(ctx,"GET",c6.DATA,retired)[0]==403
            except (OSError,ValueError,KeyError,TypeError,http.client.HTTPException,subprocess.SubprocessError):return False
        server.rotation_material_matches=guard
        print("READY",flush=True);server.serve_forever()

def request(ctx,role,method,path,body=None):
    from quantedge.experiment_registry import canonical
    conn=http.client.HTTPSConnection("127.0.0.1",PORTS[role],context=ctx,timeout=8)
    try:
        conn.request(method,path,None if body is None else canonical(body).encode(),{"Content-Type":"application/json"})
        r=conn.getresponse();raw=r.read(65537);require(len(raw)<=65536,"response bound")
        import json
        return r.status,json.loads(raw) if raw else {}
    finally:conn.close()

def child(action,root,params):
    from deployment.phase21_process_isolation import identity,deny_file,deny_directory
    q4.isolated()
    if action in ("init","genesis","transition","serve"):uid=FENCE_UID
    elif action=="intent":uid=c10.AUTH_UID
    elif action in ("broker","deny-fence","hold"):uid=UIDS[params[0]]
    else:raise ValueError("unknown child action")
    identity(os.getpid(),uid)
    if action=="init":o.keypair(fence_dir(root))
    elif action=="intent":
        a,_,_,_=config(root,False);c10.output(o.signed(c10.signer(root,"authority"),intent_body(a)))
    elif action=="genesis":
        a,intent,_,_=config(root)
        with o.locked(lockfile(root)):
            require(not journal(root).exists(),"genesis exists")
            c10.publish(journal(root),b.encoded([o.signed(fence_dir(root),row_body(a,intent,1,o.ZERO))]))
            c10.output(private_chain(root))
    elif action=="transition":
        inp=c10.input_obj()
        require(set(inp)=={"target","expected","intent"},"transition inventory")
        if params==["contended-crash"]:
            with lockfile(root).open("rb") as handle:
                try:fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:print("CONTENDED",flush=True)
                else:
                    fcntl.flock(handle,fcntl.LOCK_UN)
                    raise ValueError("exclusive lock unexpectedly acquired")
        c10.output(update(root,inp["target"],inp["expected"],params in (["crash"],["contended-crash"]),inp["intent"]))
    elif action=="serve":authority_serve(root)
    elif action=="broker":broker(root,params[0])
    elif action=="deny-fence":
        deny_directory(fence_dir(root));deny_file(fence_dir(root)/"key.pem")
        deny_file(lockfile(root),writing=True);deny_file(public(root,"floor.json"),writing=True)
    elif action=="hold":
        with Gate(root,params[0]).admission() as active:
            require(active is not None,"shared admission unavailable")
            print("READY",flush=True)
            require(sys.stdin.buffer.readline(32)==b"release\n","hold release unavailable")

def source_hashes():
    base=Path(__file__).resolve().parents[1]
    return {p:b.sha((base/p).read_bytes()) for p in SOURCE_PATHS}

def records_check(parent,records):
    require(set(records)=={"anchor","intent","chain","floor","fence_public_key"},"cutover records inventory")
    a=validate_anchor(records["anchor"]);intent=records["intent"];rows=records["chain"]
    p=parent["protocol"]
    require(a["migration_anchor_pin"]==c10.anchor_pin(p["anchor"]) and a["stage_pin"]==p["stage"]["sha256"]
            and a["checkpoint_pin"]==parent["checkpoint_pin"] and a["binding_sha256"]==parent["replacement_binding_sha256"]
            and a["migration_authority_pin"]==p["anchor"]["authority_pin"] and a["archive_pin"]==parent["public_archive_sha256"],"parent cutover binding")
    with tempfile.TemporaryDirectory() as tmp:
        pub=Path(tmp)/"fence.pem";pub.write_text(records["fence_public_key"])
        auth=Path(tmp)/"recovery.pem";auth.write_text(p["public_keys"]["authority"])
        require(b.sha(o.regular(pub,8192))==a["fence_public_pin"] and b.sha(o.regular(auth,8192))==a["migration_authority_pin"],"cutover signer pins")
        c10.checked(auth,intent,INTENT_FIELDS,intent_body(a))
        last=chain_check(a,intent,pub,rows)
        require(len(rows)==3 and last["phase"]=="DESTINATION_ACTIVE","final destination epoch")
        floor_exact(last,records["floor"])
    return records

def receipt(commit,parent,rows,records):
    require(rows==list(CASES),"incomplete cutover cases")
    records_check(parent,records)
    return b.seal({"classification":"PHASE21C11_SINGLE_MACHINE_FENCED_NATIVE_CUTOVER_FIXTURE_ONLY",
        "candidate_commit":commit,"source_sha256":source_hashes(),"case_count":len(rows),"cases":rows,
        "baseline_c10":parent,"baseline_c10_case_count":parent["case_count"],
        **{k:parent[k] for k in ("baseline_c9_case_count","baseline_c8_case_count","baseline_c7_case_count",
                                  "trust_pin","checkpoint_pin","initial_binding_sha256","replacement_binding_sha256","public_archive_sha256")},
        "protocol":records,"fence_uid":FENCE_UID,"source_broker_uid":UIDS["source"],"destination_broker_uid":UIDS["destination"],
        "actual_distinct_uid_native_broker_cutover":True,"actual_shared_lock_and_exclusive_transition":True,
        "actual_fence_service_restart":True,"actual_interrupted_cutover":True,"actual_native_destination_cas_commit":True,
        "actual_source_broker_fenced":True,"actual_root_managed_floor":True,"actual_physical_cross_host_transfer":False,
        "distributed_consensus_or_provider_fencing":False,"independent_admin_or_hardware_custody":False,
        "destination_broker_recipient_custody_same_uid":True,"destination_audit_checkpoint_snapshot_only":True,
        "production_disaster_recovery":False,"actual_c1_c2_vm_acceptance":False,
        "independent_execution_attestation":False,**b.AUTHORITY})

def verify(report,commit,report_pin,archive):
    b.candidate(commit);require(b.sha(b.encoded(report))==report_pin,"external report pin")
    parent=report["baseline_c10"];c10.verify(parent,commit,b.sha(b.encoded(parent)),archive)
    require(b.encoded(receipt(commit,parent,list(CASES),report["protocol"]))==b.encoded(report),"cutover report/source/scope")
    return b.seal({"classification":"PHASE21C11_PINNED_SINGLE_MACHINE_FENCED_CUTOVER_VERIFIED_ONLY",
        "candidate_commit":commit,"report_pin":report_pin,"case_count":len(CASES),"baseline_c10_cases":len(c10.CASES),
        "baseline_c9_cases":len(c9.CASES),"baseline_c8_cases":len(c9.c8.CASES),"baseline_c7_cases":len(c7.CASES),
        "public_archive_sha256":parent["public_archive_sha256"],"destination_epoch_pin":report["protocol"]["chain"][-1]["sha256"],
        "actual_physical_cross_host_transfer":False,"production_disaster_recovery":False,**b.AUTHORITY})

class Recovery(c10.Recovery):
    def __init__(self):
        super().__init__();self.cutover_rows=[];self.cutover_records=None;self.children=[];self.active_process={}
    def check_cutover(self,name,condition=True):
        require(condition and len(self.cutover_rows)<len(CASES) and CASES[len(self.cutover_rows)]==name,
                "C11 case failed: "+name)
        self.cutover_rows.append(name)
    def command_cutover(self,uid,action,*params):
        command=["/usr/bin/setpriv",f"--reuid={uid}",f"--regid={uid}","--clear-groups",
            "--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all","--no-new-privs","--",
            sys.executable,"-B","-m",MODULE,action,str(self.root),*map(str,params)]
        env=dict(q4.ENV,PYTHONPATH=str(self.f.source),HOME=str(self.root))
        return command,env
    def run_cutover(self,uid,action,*params,obj=None,expected=0):
        command,env=self.command_cutover(uid,action,*params)
        r=subprocess.run(command,env=env,cwd=self.f.source,umask=0o077,input=None if obj is None else b.encoded(obj),
                         capture_output=True,timeout=35)
        require(r.returncode==expected,"cutover "+action+" exit "+str(r.returncode)+" "+r.stderr.decode("ascii",errors="replace")[-300:])
        return g.strict(r.stdout) if r.stdout else None
    def spawn_cutover(self,name,uid,action,*params,stdin=subprocess.DEVNULL):
        command,env=self.command_cutover(uid,action,*params)
        p=subprocess.Popen(command,env=env,cwd=self.f.source,umask=0o077,stdin=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.children.append(p);self.active_process[name]=p
        return p
    def ready(self,p,name):
        ready=bool(select.select([p.stdout],[],[],30)[0]) and p.stdout.readline(32)==b"READY\n" and p.poll() is None
        if not ready:
            diagnostic=p.stderr.read(400).decode("ascii",errors="replace") if p.poll() is not None else ""
            raise ValueError("cutover startup "+name+": "+diagnostic)
    def start_authority(self):
        if socket_path(self.root).exists():socket_path(self.root).unlink()
        p=self.spawn_cutover("authority",FENCE_UID,"serve");self.ready(p,"authority")
    def start_broker(self,role,expected=None):
        if expected is not None:
            self.run_cutover(UIDS[role],"broker",role,expected=expected);return
        p=self.spawn_cutover(role,UIDS[role],"broker",role);self.ready(p,role)
    def kill_cutover(self,name):
        p=self.active_process.pop(name);require(p.poll() is None,"cutover child not active")
        p.kill();require(p.wait(timeout=5)==-signal.SIGKILL,"cutover SIGKILL missing")
    def exercise(self,checkpoint,binding,proxy,admin,old_token,new_token,old_back,new_back,other_back,
                 old_front,new_front,custodian,auditor,v1,v2,serial,private):
        super().exercise(checkpoint,binding,proxy,admin,old_token,new_token,old_back,new_back,other_back,
                         old_front,new_front,custodian,auditor,v1,v2,serial,private)
        from deployment.phase21_process_isolation import proc_status
        root=self.root;run=self.run_cutover;check=self.check_cutover
        require(FENCE_UID not in {c9.KEY_UID,c10.AUTH_UID,c10.DEST_UID,c7.BROKER_UID,c7.BAO_UID,*self.f.uids.values()},"fence UID collision")
        for lookup in (pwd.getpwuid,grp.getgrgid):
            try:lookup(FENCE_UID)
            except KeyError:pass
            else:raise ValueError("fence UID assigned")
        for p in Path("/proc").iterdir():
            if p.name.isdigit():
                try:s=proc_status(int(p.name))
                except FileNotFoundError:continue
                require(FENCE_UID not in map(int,s["Uid"].split()+s["Gid"].split()),"fence UID in use")
        d=fence_dir(root);d.mkdir(mode=0o700);os.chown(d,FENCE_UID,FENCE_UID)
        rpcdir=root/"cutover-rpc";rpcdir.mkdir(mode=0o755);os.chown(rpcdir,FENCE_UID,FENCE_UID);rpcdir.chmod(0o755)
        check("distinct_fence_authority_uid")
        run(FENCE_UID,"init")
        def pub(name,raw):
            path=public(root,name);b.write_new(path,raw);path.chmod(0o444);return path
        fpub=pub("fence.pem",(d/"public.pem").read_bytes())
        pub("admission.lock",b"fixture kernel lock\n")
        archive,archive_pin=self.f.pack("c11-fence-snapshot",checkpoint,self.trust_pin)
        pub("checkpoint.zip",archive.read_bytes())
        facts={"trust_pin":self.trust_pin,"checkpoint_pin":checkpoint,"initial_binding_sha256":self.old_ticket["binding_sha256"],
               "replacement_binding_sha256":binding}
        h6.validate_public(public(root,"checkpoint.zip"),archive_pin,facts)
        pub("audit-facts.json",b.encoded(facts))
        protocol=self.records
        pub("migration.json",b.encoded(protocol))
        a=validate_anchor({"classification":"QE21C11_CUTOVER_ANCHOR_V1","migration_anchor_pin":c10.anchor_pin(protocol["anchor"]),
            "stage_pin":protocol["stage"]["sha256"],"checkpoint_pin":checkpoint,"binding_sha256":binding,
            "fence_public_pin":b.sha(fpub.read_bytes()),"migration_authority_pin":protocol["anchor"]["authority_pin"],
            "archive_pin":archive_pin,"source_uid":UIDS["source"],"destination_uid":UIDS["destination"]})
        pub("anchor.json",b.encoded(a))
        def root_floor(rows,previous=None):
            last=rows[-1];chain_check(a,intent,fpub,rows)
            path=public(root,"floor.json")
            if path.exists():
                require(previous is not None and load_floor(root)==floor_for(previous) and last["previous"]==previous["sha256"]
                        and last["epoch"]==previous["epoch"]+1,"root floor cannot roll back")
            else:require(last["epoch"]==1,"root floor genesis")
            stage=path.with_name(".floor.pending")
            fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as f:f.write(b.encoded(floor_for(last)));f.flush();os.fsync(f.fileno())
            stage.chmod(0o444);os.replace(stage,path)
            fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        # Initial floor file is needed for the actual write-denial probes.
        # Root-owned placeholder is not a valid fence floor and cannot admit.
        pub("floor.json",b.encoded({"epoch":0,"pin":o.ZERO}))
        for role in UIDS:run(UIDS[role],"deny-fence",role)
        check("authority_private_signing_key_denied_to_brokers")
        config(root,False);check("signed_migration_stage_anchor_verified")
        intent=run(c10.AUTH_UID,"intent")
        pub("intent.json",b.encoded(intent));config(root);check("signed_cutover_intent_verified")
        public(root,"floor.json").unlink()
        rows1=run(FENCE_UID,"genesis");root_floor(rows1)
        check("source_active_initial_signed_epoch",chain_check(a,intent,fpub,rows1)["phase"]=="SOURCE_ACTIVE")
        dest_audit=c10.folder(root,"destination")/"cutover-front.jsonl"
        dest_audit.touch(mode=0o600);os.chown(dest_audit,c10.DEST_UID,c10.DEST_UID)
        self.start_authority()
        self.stop_protected();check("unfenced_previous_source_stopped",self.protected_process is None)
        self.start_broker("source")
        # Retire the pre-fence runnable C9 envelope before exercising cutover.
        c9.protected_file(root).unlink();self.start_protected(expected=1)
        def read(role,version=2,value=v2):return request(new_front[0],role,"GET",c6.DATA)==(200,{"fixture":value,"version":version})
        def deny(role,ctx=new_front[0],method="GET",body=None):
            return request(ctx,role,method,c6.DATA,body)==(503,{"error":"rotation unavailable"})
        check("fenced_source_actual_native_read",read("source"))
        self.start_broker("destination",expected=1);check("destination_start_before_drain_denied")
        def tx(target,expected,code=0,crash=False,approval=intent):
            return run(FENCE_UID,"transition",*(["crash"] if crash else []),obj={"target":target,"expected":expected,"intent":approval},expected=code)
        one=rows1[-1]["sha256"]
        tx("DESTINATION_ACTIVE",one,1);check("direct_activation_without_drain_denied")
        tx("DRAINED",one,1,approval=dict(intent,signature="0"*128));check("tampered_intent_denied")
        # Real kernel shared admission lock held in a separate source UID
        # process: exclusive transition must wait; simulate crash on release.
        hold=self.spawn_cutover("hold",UIDS["source"],"hold","source",stdin=subprocess.PIPE);self.ready(hold,"hold")
        transition=self.spawn_cutover("transition",FENCE_UID,"transition","contended-crash",stdin=subprocess.PIPE)
        transition.stdin.write(b.encoded({"target":"DRAINED","expected":one,"intent":intent}));transition.stdin.close();transition.stdin=None
        require(bool(select.select([transition.stdout],[],[],15)[0]) and transition.stdout.readline(32)==b"CONTENDED\n","exclusive contention not observed")
        check("exclusive_drain_waits_for_shared_admission",transition.poll() is None and g.strict(journal(root).read_bytes())==rows1)
        hold.communicate(b"release\n",timeout=5);require(hold.returncode==0,"holder failed")
        _,err=transition.communicate(timeout=15);require(transition.returncode==97,"interrupted drain exit "+err.decode(errors="replace")[-200:])
        check("drain_interrupted_before_publication",g.strict(journal(root).read_bytes())==rows1 and (d/".journal.pending").exists())
        check("interrupted_drain_source_still_active",read("source"))
        rows2=tx("DRAINED",one);two=rows2[-1]["sha256"]
        check("drain_commit_once",len(rows2)==2 and not (d/".journal.pending").exists())
        check("floor_lag_denies_source",deny("source"))
        root_floor(rows2,rows1[-1]);check("drain_floor_committed",load_floor(root)==floor_for(rows2[-1]))
        check("drained_source_read_denied",deny("source"))
        check("drained_source_write_denied",deny("source",custodian[0],"POST",{"cas":2,"fixture":v1}))
        self.start_broker("destination",expected=1);check("drained_destination_start_denied")
        check("exact_drain_replay_idempotent",tx("DRAINED",one)==rows2)
        tx("DESTINATION_ACTIVE",one,1);check("stale_predecessor_denied")
        tx("DESTINATION_ACTIVE",two,97,True)
        check("activation_interrupted_before_publication",g.strict(journal(root).read_bytes())==rows2 and (d/".journal.pending").exists())
        self.start_broker("destination",expected=1);check("interrupted_activation_both_denied",deny("source"))
        rows3=tx("DESTINATION_ACTIVE",two);three=rows3[-1]["sha256"]
        check("destination_activation_committed_once",len(rows3)==3 and tx("DESTINATION_ACTIVE",two)==rows3)
        self.start_broker("destination",expected=1);check("activation_floor_lag_denies_destination")
        root_floor(rows3,rows2[-1]);check("destination_floor_committed",load_floor(root)==floor_for(rows3[-1]))
        self.start_broker("destination")
        check("destination_actual_native_read",read("destination"))
        check("source_live_after_cutover_denied",self.active_process["source"].poll() is None and deny("source"))
        check("destination_auditor_read",request(auditor[0],"destination","GET",c6.META)==(200,{"version":2}))
        check("destination_wrong_role_denied",request(new_front[0],"destination","GET",c6.META)==(403,{"error":"denied"}))
        try:request(old_front[0],"destination","GET",c6.DATA)
        except c6.TLS_FAILURES:check("destination_retired_tls_denied")
        else:raise ValueError("retired TLS admitted")
        check("destination_stale_cas_denied",request(custodian[0],"destination","POST",c6.DATA,{"cas":1,"fixture":v1})==(400,{"error":"upstream denied"}))
        v3="fabricated-"+secrets.token_hex(24);private.append(v3)
        check("destination_current_cas_write_committed",request(custodian[0],"destination","POST",c6.DATA,{"cas":2,"fixture":v3})==(200,{"version":3}) and read("destination",3,v3))
        check("source_write_after_cutover_denied",deny("source",custodian[0],"POST",{"cas":3,"fixture":v1}))
        self.kill_cutover("authority")
        check("fence_service_sigkill_denies_both",deny("source") and deny("destination"))
        self.start_authority();check("fence_service_restart_preserves_destination",read("destination",3,v3) and deny("source"))
        # Root simulates validly signed stale state restoration, retaining the
        # independently located root floor. Fixture adversary cannot replay
        # both trusted root floor and private journal together.
        self.kill_cutover("authority")
        def fault_journal(rows):
            journal(root).write_bytes(b.encoded(rows))
        fault_journal(rows1);self.start_authority()
        check("valid_signed_stale_journal_denied_by_floor",deny("source") and deny("destination"))
        self.kill_cutover("authority");fault_journal(rows3);self.start_authority()
        check("current_journal_restored_destination_only",read("destination",3,v3) and deny("source"))
        tx("SOURCE_ACTIVE",three,1);tx("DRAINED",one,1);check("stale_source_activation_replay_denied")
        self.kill_cutover("destination");self.start_broker("destination")
        check("destination_broker_restart_exact_epoch",read("destination",3,v3))
        self.kill_cutover("source");self.start_broker("source",expected=1);check("source_restart_denied")
        self.stop_key();self.start_protected(expected=1);check("legacy_c9_restart_denied")
        self.api("GET",c6.DATA,old_token,ctx=new_back[0],want=(403,));check("native_retired_bearer_still_denied")
        obj=self.api("GET",c6.DATA,new_token,ctx=new_back[0],want=(200,))["data"]
        check("native_committed_version_exact",obj["data"]=={"fixture":v3} and obj["metadata"]["version"]==3)
        check("signed_checkpoint_unchanged",self.f.checkpoint()["sha256"]==checkpoint)
        self.cutover_records={"anchor":a,"intent":intent,"chain":rows3,"floor":load_floor(root),
                               "fence_public_key":fpub.read_text()}
        data=b.encoded(self.cutover_records)+dest_audit.read_bytes()
        check("no_private_material_in_public_cutover",all(x.encode() not in data for x in private) and b"PRIVATE KEY" not in data)
    def receipt(self,commit,baseline,initial,replacement,trust,checkpoint,archive_pin):
        parent=super().receipt(commit,baseline,initial,replacement,trust,checkpoint,archive_pin)
        return receipt(commit,parent,self.cutover_rows,self.cutover_records)
    def close(self):
        for p in self.children:
            if p.poll() is None:p.kill();p.wait(timeout=5)
            for f in (p.stdin,p.stdout,p.stderr):
                if f is not None and not f.closed:f.close()
        super().close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action");p.add_argument("params",nargs="*")
    p.add_argument("--commit");p.add_argument("--binary",type=Path);p.add_argument("--output",type=Path)
    p.add_argument("--archive",type=Path);p.add_argument("--report",type=Path);p.add_argument("--report-pin")
    args=p.parse_args()
    if args.action=="qualify":
        require(args.binary is not None and not args.output.exists() and not args.archive.exists(),"fresh outputs required")
        r=c7.qualify(args.commit,args.binary,args.output,args.archive,Recovery())
        print(b.canonical({"classification":r["classification"],"case_count":r["case_count"],"baseline_c10":r["baseline_c10_case_count"],
            "baseline_c9":r["baseline_c9_case_count"],"baseline_c8":r["baseline_c8_case_count"],"baseline_c7":r["baseline_c7_case_count"]}).decode())
    elif args.action=="verify":
        r=verify(g.strict(o.regular(args.report,c10.MAX)),args.commit,args.report_pin,args.archive)
        b.write_new(args.output,b.encoded(r));print(b.canonical(r).decode())
    else:
        try:child(args.action,Path(args.params[0]),args.params[1:])
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
            frame=traceback.extract_tb(exc.__traceback__)[-1]
            print(f"{args.action}: {type(exc).__name__} at {Path(frame.filename).name}:{frame.lineno}",file=sys.stderr)
            sys.exit(1)

if __name__=="__main__":main()
