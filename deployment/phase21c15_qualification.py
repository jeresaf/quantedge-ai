"""C.15 actual native authority, separate floor UID, and offline provider service."""
import argparse
from contextlib import closing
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
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c13_qualification as q13
from deployment import phase21c14_native_bridge as n
from deployment import phase21c14_qualification as q14
from deployment import phase21c15_floor as f15

require=b.require
CASES=("six_distinct_principals","separate_floor_tls_and_signing","floor_files_denied",
       "floor_direct_tls_denied","stale_floor_cas_denied","source_managed_legacy_bypass_denied",
       "actual_source_provider_task_committed","duplicate_same_ledger_denied","restored_empty_replica_replay_denied",
       "drain_activate","retired_source_app_denied","cross_role_task_replay_denied","actual_destination_provider_task_committed",
       "live_floor_outage_no_dispatch","floor_restart_retains_journal","combined_authority_native_rollback_denied",
       "exact_current_restore_admitted","after_intent_abort","after_native_actual_app_ambiguous",
       "after_native_forward_and_no_provider_retry","after_state_forward","after_floor_forward","all_pending_startups_denied",
       "final_floor_native_exact_agreement","direct_native_tls_denied","application_receipts_match_floor_journal",
       "no_real_provider_or_credentials")

def app(root,role,action,ledger,task,epoch,version):
    from quantedge import provider_integration as p
    from quantedge.provider_adapter import configuration
    from quantedge.intelligence_providers import encode
    from quantedge.intelligence_checkpoint import connect
    n.process_identity(n.UIDS[role]);require(role in ("source","destination") and ledger in ("primary","replica"),"app role/ledger")
    path=root/role/(ledger+".db");scope=p.managed_scope(root,role);policy=p.policy(managed=True);cfg=configuration()
    if action=="create":
        p.create(path,managed=scope);return
    before=p.snapshot(path,policy["sha256"]);result=None
    try:
        if action=="legacy":result=p.invoke(path,policy["sha256"],encode(cfg),cfg["sha256"],task)
        else:result=p.invoke_managed(path,policy["sha256"],encode(cfg),cfg["sha256"],task,root=root,role=role,epoch=epoch,version=version)
        status="RECONCILED_FIXTURE"
        require(result["status"]==status and result["worker_status"]=="SUCCEEDED","actual offline provider outcome")
    except PermissionError:status="DENIED"
    after=p.snapshot(path,policy["sha256"])
    with closing(connect(path)) as db:
        dispatch=[json.loads(x[0]) for x in db.execute("SELECT event FROM managed_dispatch ORDER BY seq")]
    body={"classification":"QE21C15_ACTUAL_OFFLINE_APPLICATION_OBSERVATION_ONLY","scope":scope,"action":action,
          "ledger":ledger,"task":task,"epoch":epoch,"version":version,"status":status,
          "before_pin":a.digest(before),"after_pin":a.digest(after),
          "before_attempts":before["ledger"]["charged"]["attempts"],"after_attempts":after["ledger"]["charged"]["attempts"],
          "dispatch":dispatch,"result":result,**b.AUTHORITY}
    print(b.encoded(o.signed(root/role,body)).decode(),end="")

def app_verify(row,cert,c,f):
    with tempfile.TemporaryDirectory() as tmp:
        pub=Path(tmp)/"pub.pem"
        pub.write_bytes(subprocess.check_output(["openssl","x509","-in",str(cert),"-pubkey","-noout"],timeout=10))
        fields=tuple(k for k in row if k not in ("signature","sha256"))
        body=o.verify_signed(pub,row,fields)
    scope=body["scope"];role=scope["role"]
    require(role in ("source","destination") and a.cert_pin(cert)==c["clients"][role]["cert_pin"] and
            scope=={"classification":"C15_MANAGED_OFFLINE_PROVIDER_ONLY","run":c["run"],"config_pin":a.digest(c),
                    "floor_binding_pin":a.digest(f),"role":role},"app scope/identity")
    require(body["classification"]=="QE21C15_ACTUAL_OFFLINE_APPLICATION_OBSERVATION_ONLY" and all(body[k]==v for k,v in b.AUTHORITY.items()),"app classification")
    if body["status"]=="DENIED":
        require(body["before_pin"]==body["after_pin"] and body["before_attempts"]==body["after_attempts"] and body["result"] is None,"denied app changed")
    else:
        require(body["status"]=="RECONCILED_FIXTURE" and body["after_attempts"]==body["before_attempts"]+1
                and body["result"]["worker_status"]=="SUCCEEDED" and body["result"]["status"]=="RECONCILED_FIXTURE"
                and body["result"]["model_calls"]==0 and body["result"]["credential_loaded"] is False,"app outcome")
    require(len(body["dispatch"])==body["after_attempts"],"app dispatch inventory")
    return body

class Fixture(q14.Fixture):
    def __init__(self,root,commit,binary):
        super().__init__(root,commit,binary);self.floor_process=None
        ca=q13.keycert(root/"floor-ca","qe15-floor-ca")
        server=q13.keycert(root/"floor-server","qe15-floor-server",ca,server=True)
        client=q13.keycert(root/"floor-client","qe15-floor-client",ca)
        signer=root/"floor-signer";signer.mkdir(mode=0o700);o.keypair(signer)
        custody=root/"custody";custody.mkdir(mode=0o700)
        self.f=f15.binding({"classification":"QE21C15_INDEPENDENT_FLOOR_BINDING_V1","config_pin":a.digest(self.c),
            "native_binding_pin":a.digest(self.m),"source_pin":a.digest(f15.source_receipt(commit)),
            "c14_summary_pin":f15.C14_REPORT_PIN,"endpoint":{"ip":"127.0.0.1","port":f15.PORT},
            "ca_pin":a.cert_pin(ca[0]),"server_pin":a.cert_pin(server[0]),"client_pin":a.cert_pin(client[0]),
            "signer_pin":b.sha((signer/"public.pem").read_bytes())},self.c,self.m)
        for name,raw in (("floor-ca.pem",ca[0].read_bytes()),("floor-signing.pem",(signer/"public.pem").read_bytes()),
                         ("floor-binding.json",b.encoded(self.f))):
            target=self.public/name;target.write_bytes(raw);target.chmod(0o444)
        for name in ("floor-server","floor-signer","custody"):q14.own_tree(root/name,f15.UID)
        q14.own_tree(root/"floor-client",n.UIDS["authority"])
        for name in f15.SRC:
            target=self.source/name
            if target.exists():continue
            target.parent.mkdir(parents=True,exist_ok=True);target.parent.chmod(0o755)
            shutil.copyfile(Path(__file__).resolve().parents[1]/name,target);target.chmod(0o444)
    def proc(self,role,act,*args):
        if act in ("client","direct","least-privilege","native-cas-negative"):
            return super().proc(role,act,*args)
        uid=f15.UID if role=="floor" else n.UIDS[role]
        return q14.command_for(uid,sys.executable,"-B","-m","deployment.phase21c15_floor",act,"--root",self.root,
                         *(("--role",role) if role in a.ROLES else ()),*args)
    def start_floor(self):
        require(self.floor_process is None,"floor already running")
        p=subprocess.Popen(self.proc("floor","floor-serve"),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
             cwd=self.source,env=self.env,umask=0o077);self.floor_process=p
        if not select.select([p.stdout],[],[],15)[0] or p.stdout.readline(32)!=b"READY\n" or p.poll() is not None:
            raise ValueError("floor startup blocked")
        q14.uid_check(p.pid,f15.UID)
    def stop_floor(self):
        p=self.floor_process;require(p is not None and p.poll() is None,"floor not live")
        p.terminate();require(p.wait(timeout=8)==-signal.SIGTERM,"floor stop");p.stdout.close();p.stderr.close();self.floor_process=None
    def floor(self):return f15.committed(self.c,self.m,self.f,a.read(self.root/"custody/state.json"))
    def floor_report(self):return a.strict(self.run("floor","floor-report")[0])
    def app(self,role,action,task=0,epoch=1,version=1,ledger="primary"):
        cmd=q14.command_for(n.UIDS[role],sys.executable,"-B","-m","deployment.phase21c15_qualification","app",
            "--root",self.root,"--role",role,"--app-action",action,"--task",task,"--epoch",epoch,"--version",version,"--ledger",ledger)
        r=subprocess.run(cmd,cwd=self.source,env=self.env,capture_output=True,timeout=40,umask=0o077)
        require(r.returncode==0,"actual app child failed: "+str(r.returncode)+" "+r.stderr.decode(errors="replace")[-500:])
        if action=="create":return None
        row=a.strict(r.stdout);app_verify(row,self.pairs[role][0],self.c,self.f);return row
    def close(self):
        if self.floor_process is not None and self.floor_process.poll() is None:
            self.floor_process.kill();self.floor_process.wait(timeout=10)
        super().close()

def qualify(commit,binary,out):
    require(os.geteuid()==0 and {name for _,name in socket.if_nameindex()}=={"lo"} and os.getpid()!=1 and os.getppid()==1,"private root namespaces required")
    for uid in (*n.UIDS.values(),f15.UID):
        for lookup in (pwd.getpwuid,grp.getgrgid):
            try:lookup(uid)
            except KeyError:pass
            else:raise ValueError("fixture UID assigned")
        for proc in Path("/proc").iterdir():
            if proc.name.isdigit():
                try:raw=(proc/"status").read_text()
                except FileNotFoundError:continue
                require(not any(str(uid) in line.split()[1:] for line in raw.splitlines() if line.startswith(("Uid:","Gid:"))),"UID already in use")
    cases=[];apps=[];faults=[]
    def check(name,condition=True):
        require(condition and name in CASES and name not in cases,"C15 case failed: "+name);cases.append(name)
    with tempfile.TemporaryDirectory(prefix="qe15-") as tmp:
        f=Fixture(Path(tmp),commit,binary);c=f.c
        def call(role,action,task,epoch,version,ledger="primary"):
            r=f.app(role,action,task,epoch,version,ledger);apps.append(r);return r
        def deny(*args,**kwargs):return call(*args,**kwargs)["status"]=="DENIED"
        def raw(role,label,epoch,version,action="write",value=None):
            req=q14.request(c,label,epoch,version,action,value);return req,f.client(role,req)
        try:
            f.run("floor","floor-init");f.start_floor();f.initialize();f.start_authority()
            check("six_distinct_principals");check("separate_floor_tls_and_signing")
            check("floor_files_denied",all(f.run(r,"deny-files")[0]==b"DENIED\n" for r in ("authority",*a.ROLES)) and f.run("floor","floor-deny-files")[0]==b"DENIED\n")
            check("floor_direct_tls_denied",all(f.run(r,"floor-direct")[0]==b"DENIED\n" for r in a.ROLES))
            check("stale_floor_cas_denied",f.run("authority","negative-cas")[0]==b"DENIED\n")
            f.app("source","create");f.app("source","create",ledger="replica");f.app("destination","create")
            check("source_managed_legacy_bypass_denied",deny("source","legacy",0,1,1))
            check("actual_source_provider_task_committed",call("source","invoke",0,1,1)["status"]=="RECONCILED_FIXTURE" and f.observe()["version"]==2)
            check("duplicate_same_ledger_denied",deny("source","invoke",0,1,2))
            check("restored_empty_replica_replay_denied",deny("source","invoke",0,1,2,"replica"))
            f.stop_authority();stale_state=(f.root/"state/state.json").read_bytes();f.stop_native()
            stale=f.snapshot("combined-stale");f.start_native();f.start_authority()
            _,d=raw("operator","drain",1,2,"drain");_,v=raw("operator","activate",2,2,"activate")
            check("drain_activate",q14.record(d)["result"]==q14.record(v)["result"]=="COMMITTED")
            check("retired_source_app_denied",deny("source","invoke",1,3,2))
            check("cross_role_task_replay_denied",deny("destination","invoke",0,3,2))
            check("actual_destination_provider_task_committed",call("destination","invoke",1,3,2)["status"]=="RECONCILED_FIXTURE" and f.observe()["version"]==3)
            before=f.floor();f.stop_floor()
            check("live_floor_outage_no_dispatch",deny("destination","invoke",2,3,3) and f.observe()["version"]==3 and f.floor()==before)
            f.start_floor();check("floor_restart_retains_journal",f.floor()==before and f.probe()["version"]==3)
            f.stop_authority();current_state=(f.root/"state/state.json").read_bytes();f.stop_native();current=f.snapshot("combined-current")
            f.restore(stale);(f.root/"state/state.json").write_bytes(stale_state);f.start_native()
            check("combined_authority_native_rollback_denied",f.observe()["version"]==2 and f.floor()==before and f.denied_start("remote floor mismatch"))
            f.stop_native();f.restore(current);(f.root/"state/state.json").write_bytes(current_state);f.start_native()
            check("exact_current_restore_admitted",f.probe()["version"]==3 and f.floor()==before)
            for i,point in enumerate(n.FAULTS):
                version=f.probe()["version"];f.start_authority(point)
                if point=="after_native":
                    rr=call("destination","invoke",2,3,version);check("after_native_actual_app_ambiguous",rr["status"]=="DENIED")
                    req=None;receipt=rr
                else:
                    req,receipt=raw("destination",point,3,version,value="fabricated-"+str(i+1)*32)
                    require(q14.outcome(receipt)==q14.OFFLINE,"crash client got response")
                f.stop_authority(True);pending=f.pending();fl=f.floor();observed=f.observe()
                require(f.denied_start("pending intent requires explicit reconciliation"),"pending startup admitted")
                res=a.strict(f.run("authority","reconcile","--pending-pin",a.digest(pending),"--floor-pin",a.digest(fl))[0])
                expect="ABORTED_UNCOMMITTED" if point=="after_intent" else "FORWARD_RECONCILED"
                require(res["decision"]==expect and res["native"]==observed and f.observe()==observed and not (f.root/"floor/pending.json").exists(),"fault reconcile")
                faults.append({"point":point,"pending":pending,"observed_floor":fl,"native":observed,"resolution":res,"client":receipt,"request":req})
                if point=="after_intent":check("after_intent_abort")
                if point=="after_native":
                    f.start_authority();check("after_native_forward_and_no_provider_retry",deny("destination","invoke",2,3,version+1));f.stop_authority()
                if point=="after_state":check("after_state_forward")
                if point=="after_floor":check("after_floor_forward")
            check("all_pending_startups_denied",len(faults)==4)
            native=f.report();floor=f.floor_report()
            s=native["state"]
            check("final_floor_native_exact_agreement",floor["state"]==s and floor["floor"]==f15.committed(c,f.m,f.f,s) and f.observe()==native["native"])
            check("direct_native_tls_denied",all(f.run(r,"direct")[0]==b"DENIED\n" for r in a.ROLES))
            check("application_receipts_match_floor_journal",all(event in s["events"] for row in apps for event in row["dispatch"]))
            check("no_real_provider_or_credentials",all(row["actual_api_spend"]==0 and not row["actual_provider_credential_loaded"] for row in apps))
            require(set(cases)==set(CASES),"case inventory")
            out=Path(out);require(out.is_dir() and not list(out.iterdir()),"fresh evidence folder")
            files={"native-report.json":native,"floor-report.json":floor,"app-observations.json":apps,"faults.json":faults}
            for name,obj in files.items():b.write_new(out/name,b.encoded(obj))
            for name,p in (("audit.pem",f.signer/"public.pem"),("floor.pem",f.public/"floor-signing.pem"),*( (r+".pem",f.pairs[r][0]) for r in a.ROLES)):
                b.write_new(out/name,p.read_bytes())
            summary=b.seal({"classification":"PHASE21C15_INDEPENDENT_UID_FLOOR_ACTUAL_OFFLINE_APP_ONLY","candidate":commit,"source_receipt":f15.source_receipt(commit),
                "c14_summary_pin":f15.C14_REPORT_PIN,"cases":list(CASES),"case_count":len(CASES),"binary_sha256":f.m["binary_sha256"],
                "app_observations":len(apps),"app_completed":2,"fault_reconciliations":4,"actual_uid_principals":{**n.UIDS,"floor":f15.UID},
                "floor_independent_physical_host":False,"production_application_integrated":False,
                "pins":{name:a.digest(obj) for name,obj in files.items()},**b.AUTHORITY})
            b.write_new(out/"summary.json",b.encoded(summary));return summary
        finally:f.close()

def verify(commit,folder,pin):
    folder=Path(folder);summary=a.read(folder/"summary.json");require(a.digest(summary)==pin,"summary pin")
    native,floor,apps,faults=[a.read(folder/x) for x in ("native-report.json","floor-report.json","app-observations.json","faults.json")]
    body=n.verify_report(native,folder/"audit.pem",a.digest(native));c=body["config"];m=body["native_binding"]
    f=f15.binding(floor["binding"],c,m);require(c["commit"]==commit and b.sha(a.regular(folder/"floor.pem",8192))==f["signer_pin"],"floor key pin")
    expected={"classification":"QE21C15_FLOOR_JOURNAL_ONLY","binding":f,"state":body["state"],
              "floor":f15.committed(c,m,f,body["state"]),**b.AUTHORITY}
    require(o.verify_signed(folder/"floor.pem",floor,tuple(expected))==expected,"signed remote floor journal")
    require(type(apps) is list and len(apps)==10,"application observation inventory")
    rows=[app_verify(x,folder/(x["scope"]["role"]+".pem"),c,f) for x in apps]
    wanted=[("source","legacy",0,"primary","DENIED"),("source","invoke",0,"primary","RECONCILED_FIXTURE"),
        ("source","invoke",0,"primary","DENIED"),("source","invoke",0,"replica","DENIED"),
        ("source","invoke",1,"primary","DENIED"),("destination","invoke",0,"primary","DENIED"),
        ("destination","invoke",1,"primary","RECONCILED_FIXTURE"),("destination","invoke",2,"primary","DENIED"),
        ("destination","invoke",2,"primary","DENIED"),("destination","invoke",2,"primary","DENIED")]
    require([(x["scope"]["role"],x["action"],x["task"],x["ledger"],x["status"]) for x in rows]==wanted,"app exact plan")
    require(all(event in body["state"]["events"] for row in rows for event in row["dispatch"]),"app/floor dispatch mismatch")
    events=body["state"]["events"]
    require([(x["role"],x["request"]["action"],x["result"]) for x in events]==[
        ("source","write","COMMITTED"),("source","write","REPLAY"),("operator","drain","COMMITTED"),
        ("operator","activate","COMMITTED"),("source","write","DENIED"),("destination","write","REPLAY"),
        ("destination","write","COMMITTED"),("destination","write","COMMITTED"),
        ("destination","write","REPLAY"),("destination","write","COMMITTED"),("destination","write","COMMITTED")]
        and body["native"]["version"]==6,"exact floor journal inventory")
    require(len(faults)==4,"fault inventory")
    for i,(point,row) in enumerate(zip(n.FAULTS,faults)):
        require(row["point"]==point,"fault order");p=row["pending"]
        seq=p["before"]["sequence"];s=n.reconstruct(c,body["state"]["events"][:seq]);nxt,event=a.advance(c,s,p["event"]["role"],p["event"]["request"])
        require(p==n.intent_for(c,m,s,nxt,event),"fault intent")
        fl=f15.committed(c,m,f,nxt if point=="after_floor" else s)
        observed=p["before" if point=="after_intent" else "after"]["native_commitment"]
        require(row["observed_floor"]==fl and row["native"]==observed,"fault observations")
        decision,result=n.reconcile_decision(c,m,nxt if point in ("after_state","after_floor") else s,f15.native_floor(fl),p,observed)
        require(row["resolution"]=={"decision":decision,"pending_pin":a.digest(p),"prior_floor_pin":a.digest(fl),
                "result_floor_pin":a.digest(f15.committed(c,m,f,result)),"native":n.native_expected(c,result)},"reconcile proof")
        if point=="after_native":
            from quantedge import provider_integration as pi
            expected_req=pi.managed_request(rows[8]["scope"],pi.policy(managed=True)["sha256"],2,3,rows[8]["version"])
            require(row["client"]==apps[8] and row["request"] is None and a.public_request(expected_req)==p["event"]["request"],"app ambiguity")
        else:a.check_receipt(c,"destination",row["request"],q14.OFFLINE,row["client"],folder/"destination.pem")
    want=b.seal({"classification":"PHASE21C15_INDEPENDENT_UID_FLOOR_ACTUAL_OFFLINE_APP_ONLY","candidate":commit,"source_receipt":f15.source_receipt(commit),
                "c14_summary_pin":f15.C14_REPORT_PIN,"cases":list(CASES),"case_count":len(CASES),"binary_sha256":m["binary_sha256"],
                "app_observations":len(apps),"app_completed":2,"fault_reconciliations":4,"actual_uid_principals":{**n.UIDS,"floor":f15.UID},
                "floor_independent_physical_host":False,"production_application_integrated":False,
                "pins":{name:a.digest(obj) for name,obj in zip(("native-report.json","floor-report.json","app-observations.json","faults.json"),(native,floor,apps,faults))},**b.AUTHORITY})
    require(summary==want,"summary binding")
    return b.seal({"classification":"PHASE21C15_PINNED_FIXTURE_EVIDENCE_VERIFIED_ONLY","candidate":commit,"summary_pin":pin,
                   "cases":len(CASES),"native_final_version":body["native"]["version"],"actual_app_completed":2,
                   "independent_physical_host_acceptance":False,**b.AUTHORITY})

def main():
    p=argparse.ArgumentParser();p.add_argument("action",choices=("qualify","verify","app"));p.add_argument("--commit");p.add_argument("--binary")
    p.add_argument("--folder",type=Path);p.add_argument("--summary-pin");p.add_argument("--output",type=Path)
    p.add_argument("--root",type=Path);p.add_argument("--role",choices=("source","destination"));p.add_argument("--app-action",choices=("create","invoke","legacy"))
    p.add_argument("--task",type=int);p.add_argument("--epoch",type=int);p.add_argument("--version",type=int);p.add_argument("--ledger",choices=("primary","replica"))
    args=p.parse_args()
    if args.action=="app":app(args.root,args.role,args.app_action,args.ledger,args.task,args.epoch,args.version);return
    if args.action=="qualify":result=qualify(args.commit,args.binary,args.folder)
    else:
        result=verify(args.commit,args.folder,args.summary_pin);b.write_new(args.output,b.encoded(result))
    print(b.encoded(result).decode(),end="")
if __name__=="__main__":main()
