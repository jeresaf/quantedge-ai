"""Native persistent Raft-store OpenBao qualification in fresh loopback/PID namespaces.

Root supervises isolated disposable principals and deliberately restores only
the native test store. Application-role subprocesses never receive native
keys, tokens or administrator material. No provider/production resources.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import pwd
import grp
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from deployment import phase21b_boundary as b
from deployment import phase21c13_authority as a
from deployment import phase21c13_qualification as q13
from deployment import phase21c14_native_bridge as n

CASES=(
 "five_distinct_capability_free_principals","actual_native_initialization_and_cas_required",
 "native_server_and_bridge_trust_separate_from_front","authority_native_token_exact_acl","native_cas_engine_rejects_missing_and_stale",
 "unenrolled_native_client_login_denied","all_application_uid_native_private_files_denied",
 "all_application_uid_direct_native_tls_denied","exact_native_19_operation_network_plan",
 "active_source_outage_no_native_write","destination_outage_no_grant",
 "signed_21_application_observations_match_plan","native_cold_snapshot_v2",
 "native_v3_persisted_after_cold_restart","stale_native_v2_restore_blocks_authority",
 "same_version_wrong_native_value_blocks_authority","exact_current_native_restore_admitted",
 "live_native_outage_fails_closed","pending_intent_wrong_pin_denied",
 "pending_unrelated_native_commit_denied","after_intent_actual_exit_and_abort",
 "after_native_actual_exit_and_forward","after_state_actual_exit_and_forward",
 "after_floor_actual_exit_and_forward","all_pending_startups_denied","no_duplicate_native_cas_after_reconcile",
 "concurrent_actual_native_cas_single_winner","final_source_denied_destination_read",
 "retired_source_direct_native_tls_denied","native_final_exact_commitment",
 "public_evidence_excludes_private_material","signed_final_report_exact_replay"
)
require=b.require

def binary_hash(path):
    with Path(path).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def command_for(uid,*args):
    return ["/usr/bin/setpriv",f"--reuid={uid}",f"--regid={uid}","--clear-groups","--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all","--no-new-privs","--",*map(str,args)]

def uid_check(pid,uid):
    d=dict(line.split(":",1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
    require(d["Uid"].split()==[str(uid)]*4 and d["Gid"].split()==[str(uid)]*4 and not d["Groups"].split()
        and d["NoNewPrivs"].strip()=="1" and all(int(d[k],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb")),"native UID/capability boundary")

def own_tree(path,uid):
    for p in (path,*path.rglob("*")):
        require(not p.is_symlink(),"unexpected fixture symlink")
        os.chown(p,uid,uid)
        p.chmod(0o700 if p.is_dir() else 0o600)

class Fixture:
    def __init__(self,root,commit,binary):
        self.root=root;self.commit=commit;self.binary=Path(binary).resolve(strict=True);self.native=None;self.authority=None
        self.logs=[];self.admin=None;self.unseal=None;self.root.chmod(0o755)
        require(self.binary.is_file() and self.binary.stat().st_size<=256*1024*1024,"bounded release")
        v=subprocess.check_output([str(self.binary),"version"],timeout=10).decode()
        require(v.startswith("OpenBao v"+n.VERSION+" ") or v.startswith("OpenBao v"+n.VERSION+"("),"pinned release version")
        self.c,ca,self.pairs,_,self.signer,_=q13.prepare(root,commit)
        self.public=root/"public";self.public.mkdir(mode=0o755)
        native_ca=q13.keycert(root/"native-ca","qe14-native-ca")
        native_pair=q13.keycert(root/"native","qe14-native-server",native_ca,server=True)
        bridge=q13.keycert(root/"bridge",n.ROLE,native_ca)
        admin=q13.keycert(root/"native-admin","qe14-admin",native_ca)
        rogue=q13.keycert(root/"native-unenrolled","qe14-unenrolled",native_ca)
        self.admin_ctx=n.client_context(native_ca[0],*admin);self.rogue_ctx=n.client_context(native_ca[0],*rogue)
        self.m=n.binding({"classification":"QE21C14_NATIVE_BINDING_V1","config_pin":a.digest(self.c),
            "source_pin":a.digest(n.source_receipt(commit)),"candidate":commit,"c13_report_pin":n.C13_REPORT_PIN,
            "binary_sha256":binary_hash(self.binary),"release":n.VERSION,"endpoint":{"ip":"127.0.0.1","port":n.PORT},
            "mount":n.MOUNT,"auth_mount":n.AUTH,"native_ca_pin":a.cert_pin(native_ca[0]),"native_server_pin":a.cert_pin(native_pair[0]),
            "native_bridge_pin":a.cert_pin(bridge[0])},self.c)
        for path,raw in ((self.public/"config.json",b.encoded(self.c)),(self.public/"native.json",b.encoded(self.m)),
            (self.public/"front-ca.pem",ca[0].read_bytes()),(self.public/"native-ca.pem",native_ca[0].read_bytes())):
            path.write_bytes(raw);path.chmod(0o444)
        self.exe=self.public/"bao";shutil.copyfile(self.binary,self.exe);self.exe.chmod(0o555)
        require(binary_hash(self.exe)==self.m["binary_sha256"],"binary copy mismatch")
        self.source=root/"src";self.source.mkdir(mode=0o755)
        base=Path(__file__).resolve().parents[1]
        for name in n.SRC:
            target=self.source/name;target.parent.mkdir(parents=True,exist_ok=True);target.parent.chmod(0o755)
            shutil.copyfile(base/name,target);target.chmod(0o444)
        for role in a.ROLES:own_tree(root/role,n.UIDS[role])
        for name in ("authority","bridge","signer","state","floor"):
            p=root/name
            if not p.exists():p.mkdir(mode=0o700)
            own_tree(p,n.UIDS["authority"])
        self.store=root/"native/store";self.store.mkdir(mode=0o700)
        (root/"native/audit.jsonl").touch(mode=0o600,exist_ok=False)
        self.config=root/"native/server.hcl"
        self.config.write_text('ui = false\ncluster_addr = "https://127.0.0.1:18425"\nunsafe_allow_api_audit_creation = true\n'
          'api_addr = "https://127.0.0.1:'+str(n.PORT)+'"\nstorage "raft" {\n path = "'+str(self.store)+'"\n node_id = "qe21c14-single"\n performance_multiplier = 1\n}\n'
          'listener "tcp" {\n address = "127.0.0.1:'+str(n.PORT)+'"\n cluster_address = "127.0.0.1:18425"\n tls_cert_file = "'+str(native_pair[0])+
          '"\n tls_key_file = "'+str(native_pair[1])+'"\n tls_min_version = "tls13"\n tls_require_and_verify_client_cert = true\n'
          ' tls_client_ca_file = "'+str(self.public/"native-ca.pem")+'"\n}\n')
        own_tree(root/"native",n.UIDS["bao"])
        self.env={"PATH":str(Path(sys.executable).parent)+":/usr/bin:/bin","HOME":str(root),"LANG":"C","PYTHONPATH":str(self.source),"PYTHONDONTWRITEBYTECODE":"1"}
    def api(self,method,path,body=None,auth=True,want=(200,204)):
        status,obj=n.transport(self.admin_ctx,self.m["native_server_pin"],method,path,self.admin if auth else None,body)
        require(status in want,"native fixture status "+method+" "+path+" "+str(status))
        return obj
    def observe(self):
        return n.observation(self.api("GET",n.DATA,want=(200,)),self.c["run"])
    def start_native(self,first=False):
        require(self.native is None,"native already running")
        log=(self.root/("bao-log-"+str(len(self.logs)))).open("wb");self.logs.append(log)
        self.native=subprocess.Popen(command_for(n.UIDS["bao"],self.exe,"server","-config",self.config),
                                      stdin=subprocess.DEVNULL,stdout=log,stderr=log,
                                      cwd=self.root/"native",env=dict(self.env,HOME=str(self.root/"native")))
        for _ in range(150):
            if self.native.poll() is not None:
                # Only pre-initialization logs: later starts may hold credentials.
                diagnostic=Path(log.name).read_text(errors="replace")[-1800:] if first else ""
                raise ValueError("OpenBao process exited: "+str(self.native.returncode)+" "+diagnostic)
            try:
                status,d=n.transport(self.admin_ctx,self.m["native_server_pin"],"GET","/sys/health")
                if status in (501,503):
                    require(status==(501 if first else 503) and d["initialized"] is (not first) and d["sealed"] is True,"native startup state")
                    uid_check(self.native.pid,n.UIDS["bao"]);break
            except (OSError,ValueError):pass
            time.sleep(.1)
        else:raise ValueError("native not ready")
        if not first:self.unseal_native()
    def unseal_native(self):
        require(self.api("PUT","/sys/unseal",{"key":self.unseal},auth=False)["sealed"] is False,"unseal failed")
        for _ in range(150):
            status,d=n.transport(self.admin_ctx,self.m["native_server_pin"],"GET","/sys/health")
            if status==200 and d["sealed"] is False and d["initialized"] is True:return
            time.sleep(.1)
        raise ValueError("native did not become active")
    def stop_native(self):
        require(self.native is not None and self.native.poll() is None,"native process not live")
        self.native.terminate();require(self.native.wait(timeout=15) in (0,-signal.SIGTERM),"native stop failed");self.native=None
    def initialize(self):
        self.start_native(True)
        obj=self.api("PUT","/sys/init",{"secret_shares":1,"secret_threshold":1},auth=False)
        self.admin=obj["root_token"];self.unseal=obj["keys_base64"][0];self.unseal_native()
        self.api("PUT","/sys/audit/qe14-file",{"type":"file","options":{"file_path":str(self.root/"native/audit.jsonl"),"log_raw":"false"}})
        self.api("POST","/sys/mounts/"+n.MOUNT,{"type":"kv","options":{"version":"2"}})
        # Wait for the mounted KV v2 config endpoint to be usable; do not
        # weaken the CAS setting if backend initialization is delayed.
        for _ in range(50):
            status,_=n.transport(self.admin_ctx,self.m["native_server_pin"],"GET","/"+n.MOUNT+"/config",self.admin)
            if status==200:break
            require(status in (400,404),"unexpected KV configuration status");time.sleep(.1)
        else:raise ValueError("KV v2 not ready")
        self.api("POST","/"+n.MOUNT+"/config",{"cas_required":True})
        require(self.api("GET","/"+n.MOUNT+"/config",want=(200,))["data"]["cas_required"] is True,"CAS requirement absent")
        self.api("PUT","/sys/policies/acl/"+n.POLICY,{"policy":json.dumps({"path":{n.DATA.lstrip("/"):{"capabilities":["read","create","update"]}}})})
        self.api("POST","/sys/auth/"+n.AUTH,{"type":"cert"})
        self.api("POST","/auth/"+n.AUTH+"/certs/"+n.ROLE,{"certificate":(self.root/"bridge/leaf.pem").read_text(),
            "allowed_common_names":[n.ROLE],"token_policies":[n.POLICY],"token_no_default_policy":True,"token_ttl":"600s",
            "token_max_ttl":"600s","token_explicit_max_ttl":"600s","token_type":"service","token_bound_cidrs":["127.0.0.1/32"]})
        self.api("POST",n.DATA,{"options":{"cas":0},"data":{"fixture":a.GENESIS_VALUE,"run":self.c["run"],"transaction":a.ZERO}})
        require(self.observe()==n.native_expected(self.c,a.initial(self.c)),"native genesis")
        self.run("authority","init")
    def proc(self,role,act,*args):
        return command_for(n.UIDS[role],sys.executable,"-B","-m","deployment.phase21c14_native_bridge",act,
                           "--root",self.root,*(( "--role",role) if role in a.ROLES else ()),*args)
    def run(self,role,act,*args,obj=None,expected=0):
        r=subprocess.run(self.proc(role,act,*args),input=None if obj is None else b.encoded(obj),capture_output=True,
                         cwd=self.source,env=self.env,timeout=35,umask=0o077)
        require(r.returncode==expected,"child "+role+"/"+act+" status "+str(r.returncode)+" "+r.stderr.decode("ascii",errors="replace")[-180:])
        return r.stdout,r.stderr
    def probe(self,expected=0):
        raw,err=self.run("authority","probe",expected=expected)
        return a.strict(raw) if expected==0 else err.decode().strip()
    def denied_start(self,expected):
        _,err=self.run("authority","serve",expected=3)
        return err.decode().strip()=="BLOCKED: "+expected
    def start_authority(self,fault=None):
        require(self.authority is None,"authority already running")
        extra=("--fault",fault) if fault else ()
        self.authority=subprocess.Popen(self.proc("authority","serve",*extra),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,cwd=self.source,env=self.env,umask=0o077)
        p=self.authority
        if not select.select([p.stdout],[],[],15)[0] or p.stdout.readline(32)!=b"READY\n" or p.poll() is not None:
            msg=p.stderr.read(180).decode("ascii",errors="replace") if p.poll() is not None else ""
            raise ValueError("authority startup blocked "+msg)
        uid_check(p.pid,n.UIDS["authority"])
    def stop_authority(self,crash=False):
        p=self.authority;require(p is not None,"authority not running")
        if crash:require(p.wait(timeout=8)==97,"actual fault exit not observed")
        else:
            require(p.poll() is None,"authority unexpectedly exited");p.terminate();require(p.wait(timeout=8)==-signal.SIGTERM,"authority stop")
        p.stdout.close();p.stderr.close();self.authority=None
    def client(self,role,req):
        raw,_=self.run(role,"client",obj=req);row=a.strict(raw)
        a.check_receipt(self.c,role,req,row["outcome"],row,self.pairs[role][0]);return row
    def read_state(self):return a.read(self.root/"state/state.json",True) if os.geteuid()!=0 else a.read(self.root/"state/state.json")
    def floor(self):return a.read(self.root/"floor/floor.json")
    def pending(self):return a.read(self.root/"floor/pending.json")
    def report(self):
        raw,_=self.run("authority","report");r=a.strict(raw)
        n.verify_report(r,self.signer/"public.pem",a.digest(r));return r
    def snapshot(self,name):
        require(self.native is None,"cold snapshot requires stopped backend")
        dest=self.root/name;require(not dest.exists(),"fresh snapshot")
        shutil.copytree(self.store,dest);return dest
    def restore(self,snapshot):
        require(self.native is None and snapshot.parent==self.root,"cold fixture restore only")
        shutil.rmtree(self.store);shutil.copytree(snapshot,self.store);own_tree(self.store,n.UIDS["bao"])
    def close(self):
        for p in (self.authority,self.native):
            if p is not None and p.poll() is None:p.kill();p.wait(timeout=10)
        for l in self.logs:l.close()

OFFLINE={"status":0,"response":{"error":"authority unavailable; no local fallback"}}
def outcome(receipt):return receipt["outcome"]
def record(receipt):return outcome(receipt)["response"]["record"]
def request(c,label,epoch,version,action="write",value=None):
    return {"nonce":b.sha((c["run"]+":qe14:"+label).encode())[:32],"action":action,"epoch":epoch,"version":version,"value":value}

def qualify(commit,binary,out):
    require(os.geteuid()==0 and {name for _,name in socket.if_nameindex()}=={"lo"} and os.getpid()!=1 and os.getppid()==1,
            "root child in disposable loopback and PID namespaces required")
    for uid in n.UIDS.values():
        for lookup in (pwd.getpwuid,grp.getgrgid):
            try:lookup(uid)
            except KeyError:pass
            else:raise ValueError("fixture UID assigned")
        for p in Path("/proc").iterdir():
            if p.name.isdigit():
                try:k=(p/"status").read_text()
                except FileNotFoundError:continue
                require(not any(str(uid) in line.split()[1:] for line in k.splitlines() if line.startswith(("Uid:","Gid:"))),"UID already in use")
    rows=[]
    def check(name,condition=True):
        require(condition and name in CASES and name not in rows,"C14 case failed: "+name)
        rows.append(name)
    with tempfile.TemporaryDirectory(prefix="qe14-") as tmp:
        f=Fixture(Path(tmp),commit,binary);c=f.c
        try:
            f.initialize();f.start_authority()
            check("five_distinct_capability_free_principals")
            check("actual_native_initialization_and_cas_required",f.observe()==n.native_expected(c,a.initial(c)))
            check("native_server_and_bridge_trust_separate_from_front")
            check("authority_native_token_exact_acl",f.run("authority","least-privilege")[0]==b"DENIED\n")
            check("native_cas_engine_rejects_missing_and_stale",f.run("authority","native-cas-negative")[0]==b"DENIED\n")
            status,_=n.transport(f.rogue_ctx,f.m["native_server_pin"],"POST",n.LOGIN,body={"name":n.ROLE})
            check("unenrolled_native_client_login_denied",status in (400,403))
            check("all_application_uid_native_private_files_denied",all(f.run(r,"deny-files")[0]==b"DENIED\n" for r in a.ROLES))
            check("all_application_uid_direct_native_tls_denied",all(f.run(r,"direct")[0]==b"DENIED\n" for r in a.ROLES))
            observations=[];partition={};steps=a.plan(c);stale=None
            for i,w in enumerate(steps):
                receipt=f.client(w["role"],w["request"]);row=record(receipt)
                require(row["result"]==w["expected"] and row["epoch"]==w["result_epoch"] and row["version"]==w["result_version"],w["label"])
                observations.append(receipt)
                if i==3:
                    f.stop_authority()
                    partition["source"]=f.client("source",a.partition_probe(c,"source"))
                    check("active_source_outage_no_native_write",outcome(partition["source"])==OFFLINE and f.observe()["version"]==2)
                    f.stop_native();stale=f.snapshot("native-v2");check("native_cold_snapshot_v2")
                    f.start_native();f.start_authority()
            plan=f.report();body=n.verify_report(plan,f.signer/"public.pem",a.digest(plan))
            check("exact_native_19_operation_network_plan",a.verify_plan(body)==19 and f.observe()==body["native"])
            f.stop_authority()
            partition["destination"]=f.client("destination",a.partition_probe(c,"destination"))
            check("destination_outage_no_grant",outcome(partition["destination"])==OFFLINE)
            obs={"network_plan":observations,"partition_observations":partition}
            certs={r:f.pairs[r][0] for r in a.ROLES}
            check("signed_21_application_observations_match_plan",a.verify_observations(body,obs,certs)==21)
            # Native store only, cold snapshots. Keep the authority floor current.
            f.stop_native();current=f.snapshot("native-v3");f.start_native()
            check("native_v3_persisted_after_cold_restart",f.observe()==body["native"] and f.probe()["version"]==3)
            f.stop_native();f.restore(stale);f.start_native()
            check("stale_native_v2_restore_blocks_authority",f.observe()["version"]==2 and f.denied_start("native commitment mismatch"))
            f.api("POST",n.DATA,{"options":{"cas":2},"data":{"fixture":"fabricated-"+"f"*32,"run":c["run"],"transaction":b.sha(b"alternate-fork")}})
            check("same_version_wrong_native_value_blocks_authority",f.observe()["version"]==3 and f.observe()!=body["native"]
                and f.denied_start("native commitment mismatch"))
            f.stop_native();f.restore(current);f.start_native()
            check("exact_current_native_restore_admitted",f.observe()==body["native"] and f.probe()["version"]==3)
            f.start_authority();before=f.floor();f.stop_native()
            offline=f.client("destination",request(c,"backend-outage",3,3,"read"))
            check("live_native_outage_fails_closed",outcome(offline)["status"]==503 and f.floor()==before)
            f.stop_authority();f.start_native()
            # Four actual authority process exits. The native and floor evidence
            # is retained for exact reconciliation and offline replay.
            faults=[]
            for point,label in zip(n.FAULTS,("after_intent_actual_exit_and_abort","after_native_actual_exit_and_forward",
                                           "after_state_actual_exit_and_forward","after_floor_actual_exit_and_forward")):
                prior=f.probe();v=prior["version"];r=request(c,point,3,v,value="fabricated-"+str(len(faults)+1)*32)
                f.start_authority(point);signed=f.client("destination",r);f.stop_authority(True)
                require(outcome(signed)==OFFLINE,"crash client must not receive response")
                pending=f.pending();floor=f.floor();observed=f.observe()
                require(f.denied_start("pending intent requires explicit reconciliation"),"pending startup not blocked")
                if point=="after_intent":
                    require(observed==pending["before"]["native_commitment"],"intent fault mutated native")
                    raw,err=f.run("authority","reconcile","--pending-pin",b.sha(b"wrong"),"--floor-pin",a.digest(floor),expected=3)
                    check("pending_intent_wrong_pin_denied",err.decode().strip()=="BLOCKED: external reconciliation pins")
                    # An unrelated native write MUST NOT be auto-adopted.
                    f.api("POST",n.DATA,{"options":{"cas":v},"data":{"fixture":"fabricated-"+"e"*32,"run":c["run"],"transaction":b.sha(b"unrelated-native-write")}})
                    _,err=f.run("authority","reconcile","--pending-pin",a.digest(pending),"--floor-pin",a.digest(floor),expected=3)
                    check("pending_unrelated_native_commit_denied",err.decode().strip()=="BLOCKED: native commitment not exact pending successor")
                    f.stop_native();f.restore(current);f.start_native();require(f.observe()==observed,"exact prior native restore")
                else:require(observed==pending["after"]["native_commitment"],"native commit missing")
                raw,_=f.run("authority","reconcile","--pending-pin",a.digest(pending),"--floor-pin",a.digest(floor))
                resolved=a.strict(raw);expect="ABORTED_UNCOMMITTED" if point=="after_intent" else "FORWARD_RECONCILED"
                require(resolved["decision"]==expect and resolved["native"]==observed and f.observe()==observed and not (f.root/"floor/pending.json").exists(),"reconciliation result")
                check(label)
                faults.append({"point":point,"request":r,"client_observation":signed,"exit":97,"pending":pending,"observed_floor":floor,
                               "native_after_fault":observed,"resolution":resolved})
            check("all_pending_startups_denied",len(faults)==4)
            check("no_duplicate_native_cas_after_reconcile",f.observe()["version"]==6 and f.probe()["version"]==6)
            f.start_authority();writes=[request(c,"parallel-"+str(i),3,6,value="fabricated-"+str(i)*32) for i in (7,8)]
            with ThreadPoolExecutor(max_workers=2) as pool:concurrent=list(pool.map(lambda r:f.client("destination",r),writes))
            check("concurrent_actual_native_cas_single_winner",sorted(record(r)["result"] for r in concurrent)==["CAS_MISMATCH","COMMITTED"] and f.observe()["version"]==7)
            last_requests=[request(c,"final-source",3,7,"read"),request(c,"final-destination",3,7,"read")]
            last=[f.client("source",last_requests[0]),f.client("destination",last_requests[1])]
            check("final_source_denied_destination_read",record(last[0])["result"]=="DENIED" and record(last[1])["result"]=="READ")
            check("retired_source_direct_native_tls_denied",f.run("source","direct")[0]==b"DENIED\n")
            final=f.report();final_body=n.verify_report(final,f.signer/"public.pem",a.digest(final))
            check("native_final_exact_commitment",final_body["native"]==f.observe() and final_body["native"]["version"]==7)
            check("signed_final_report_exact_replay",len(final_body["state"]["events"])==26)
            transitions={"faults":faults,"backend_outage":{"request":request(c,"backend-outage",3,3,"read"),"receipt":offline},
                         "concurrent_requests":writes,"concurrent_receipts":concurrent,"final_requests":last_requests,"final_receipts":last}
            all_material=b.encoded([plan,final,obs,transitions])
            check("public_evidence_excludes_private_material",f.admin.encode() not in all_material and f.unseal.encode() not in all_material
                 and b"PRIVATE KEY" not in all_material)
            require(set(rows)==set(CASES),"case inventory")
            files={"plan-report.json":plan,"final-report.json":final,"observations.json":obs,"transitions.json":transitions}
            out=Path(out);require(out.is_dir() and not list(out.iterdir()),"fresh evidence directory")
            for name,obj in files.items():b.write_new(out/name,b.encoded(obj))
            b.write_new(out/"audit-public.pem",(f.signer/"public.pem").read_bytes())
            for r,p in certs.items():b.write_new(out/(r+".pem"),p.read_bytes())
            summary=b.seal({"classification":"PHASE21C14_NATIVE_APPLICATION_ROLE_FIXTURE_ONLY","candidate_commit":commit,
                "source_receipt":n.source_receipt(commit),"c13_report_pin":n.C13_REPORT_PIN,"binary_sha256":f.m["binary_sha256"],
                "case_count":len(CASES)+19,"additional_cases":list(CASES),"native_plan_cases":19,"signed_plan_observations":21,
                "actual_uid_principals":n.UIDS,"report_pins":{name:a.digest(obj) for name,obj in files.items()},
                "audit_public_pin":f.c["audit_public_pin"],"actual_native_backend":True,"native_storage":"raft",
                "physical_host_independently_attested":False,"actual_c1_c2_vm_acceptance":False,"production_application_integrated":False,**b.AUTHORITY})
            b.write_new(out/"summary.json",b.encoded(summary))
            return summary
        finally:f.close()

def verify(commit,folder,summary_pin):
    folder=Path(folder);summary=a.read(folder/"summary.json");require(a.digest(summary)==summary_pin,"external summary pin")
    pub=folder/"audit-public.pem"
    plan,final,obs,tr=[a.read(folder/name) for name in ("plan-report.json","final-report.json","observations.json","transitions.json")]
    pb=n.verify_report(plan,pub,a.digest(plan));fb=n.verify_report(final,pub,a.digest(final));c=pb["config"];m=pb["native_binding"]
    require(c["commit"]==commit and fb["config"]==c and fb["native_binding"]==m,"candidate/bridge binding")
    certs={r:folder/(r+".pem") for r in a.ROLES}
    require(a.verify_plan(pb)==19 and a.verify_observations(pb,obs,certs)==21,"plan observations")
    a.exact(tr,("faults","backend_outage","concurrent_requests","concurrent_receipts","final_requests","final_receipts"))
    s=pb["state"];require(fb["state"]["events"][:19]==s["events"],"final plan prefix")
    outage=tr["backend_outage"];r=request(c,"backend-outage",3,3,"read")
    require(outage["request"]==r,"native outage request")
    a.check_receipt(c,"destination",r,{"status":503,"response":{"error":"authority unavailable"}},outage["receipt"],certs["destination"])
    require(type(tr["faults"]) is list and len(tr["faults"])==4,"fault inventory")
    for i,(point,row) in enumerate(zip(n.FAULTS,tr["faults"])):
        a.exact(row,("point","request","client_observation","exit","pending","observed_floor","native_after_fault","resolution"))
        r=request(c,point,3,s["version"],value="fabricated-"+str(i+1)*32)
        require(row["point"]==point and type(row["exit"]) is int and row["exit"]==97 and row["request"]==r,"fault request/exit")
        a.check_receipt(c,"destination",r,OFFLINE,row["client_observation"],certs["destination"])
        successor,event=a.advance(c,s,"destination",a.public_request(r));p=n.intent_for(c,m,s,successor,event)
        require(row["pending"]==p,"fault intent binding")
        want_floor=p["after"] if point=="after_floor" else p["before"]
        want_native=p["before"]["native_commitment"] if point=="after_intent" else p["after"]["native_commitment"]
        require(row["observed_floor"]==want_floor and row["native_after_fault"]==want_native,"fault observed state")
        current=successor if point in ("after_state","after_floor") else s
        decision,next_state=n.reconcile_decision(c,m,current,want_floor,p,want_native)
        require(row["resolution"]=={"decision":decision,"pending_pin":a.digest(p),"prior_floor_pin":a.digest(want_floor),
                "result_floor_pin":a.digest(n.floor_for(c,m,next_state)),"native":n.native_expected(c,next_state)},"fault reconciliation receipt")
        s=next_state
    require(s["version"]==6,"native recovered version")
    reqs=[request(c,"parallel-"+str(i),3,6,value="fabricated-"+str(i)*32) for i in (7,8)]
    require(tr["concurrent_requests"]==reqs and len(tr["concurrent_receipts"])==2,"parallel observations")
    by_nonce={r["nonce"]:(r,receipt) for r,receipt in zip(reqs,tr["concurrent_receipts"])}
    for row in fb["state"]["events"][len(s["events"]):len(s["events"])+2]:
        r,receipt=by_nonce.pop(row["request"]["nonce"]);s,event=a.advance(c,s,"destination",a.public_request(r))
        require(row==event,"parallel journal");a.check_receipt(c,"destination",r,{"status":200,"response":{"record":event}},receipt,certs["destination"])
    require(not by_nonce and s["version"]==7,"exactly one CAS")
    reqs=[request(c,"final-source",3,7,"read"),request(c,"final-destination",3,7,"read")]
    require(tr["final_requests"]==reqs and len(tr["final_receipts"])==2,"final observations")
    for role,r,receipt in zip(("source","destination"),reqs,tr["final_receipts"]):
        s,event=a.advance(c,s,role,a.public_request(r));a.check_receipt(c,role,r,{"status":200,"response":{"record":event}},receipt,certs[role])
    require(s==fb["state"] and fb["native"]["version"]==7,"final exact native journal")
    expected=b.seal({"classification":"PHASE21C14_NATIVE_APPLICATION_ROLE_FIXTURE_ONLY","candidate_commit":commit,
        "source_receipt":n.source_receipt(commit),"c13_report_pin":n.C13_REPORT_PIN,"binary_sha256":m["binary_sha256"],
        "case_count":len(CASES)+19,"additional_cases":list(CASES),"native_plan_cases":19,"signed_plan_observations":21,
        "actual_uid_principals":n.UIDS,"report_pins":{name:a.digest(obj) for name,obj in zip(("plan-report.json","final-report.json","observations.json","transitions.json"),(plan,final,obs,tr))},
        "audit_public_pin":c["audit_public_pin"],"actual_native_backend":True,"native_storage":"raft",
        "physical_host_independently_attested":False,"actual_c1_c2_vm_acceptance":False,"production_application_integrated":False,**b.AUTHORITY})
    require(b.encoded(summary)==b.encoded(expected),"summary/source/scope mismatch")
    return b.seal({"classification":"PHASE21C14_PINNED_NATIVE_EVIDENCE_VERIFIED_ONLY","candidate_commit":commit,
                   "summary_pin":summary_pin,"cases":summary["case_count"],"native_final_version":7,
                   "explicit_fault_reconciliations":4,"actual_independent_host_acceptance":False,**b.AUTHORITY})

def main():
    p=argparse.ArgumentParser();p.add_argument("action",choices=("qualify","verify"));p.add_argument("--commit",required=True)
    p.add_argument("--binary");p.add_argument("--folder",type=Path,required=True);p.add_argument("--summary-pin");p.add_argument("--output",type=Path)
    args=p.parse_args()
    if args.action=="qualify":print(b.encoded(qualify(args.commit,args.binary,args.folder)).decode(),end="")
    else:
        r=verify(args.commit,args.folder,args.summary_pin);b.write_new(args.output,b.encoded(r));print(b.encoded(r).decode(),end="")
if __name__=="__main__":main()
