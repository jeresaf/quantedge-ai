"""Real hosted five-network-node managed application qualification; no owner admission."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import pwd
import grp
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Barrier
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c14_native_bridge as n
from deployment import phase21c14_qualification as q14
from deployment import phase21c15_floor as f15
from deployment import phase21c16_network as x
from deployment import phase21c16_qualification as q
from deployment import phase21c17_application as app
from quantedge import provider_integration as p

require=b.require
BASELINE="32a3c866e5385ddf59b841a46d9638b49dc9d0e6"
C16_SUMMARY_PIN="d6dd6db5b101b93dbec710d0b09652f81050e763fd8338ae3ecf7eeec919756e"
CLASS="QE21C17_HOSTED_CROSS_NODE_OFFLINE_APPLICATION_ONLY"
CASES=("five_network_nodes_six_principals","external_pin_required","wrong_node_rejected",
       "legacy_bypass_denied","loopback_fallback_denied","source_partition_no_worker",
       "native_partition_no_worker","floor_partition_no_worker","source_task_reconciled",
       "source_duplicate_denied","source_empty_replica_replay_denied","drain_activate",
       "retired_source_denied","cross_role_replay_denied","destination_replica_concurrent_single_winner",
       "destination_floor_partition_no_worker","after_native_crash_no_worker",
       "pending_startup_denied","wrong_reconciliation_pin_denied","partitioned_reconciliation_denied",
       "exact_forward_reconciliation","ambiguous_task_retry_denied_both_replicas",
       "signed_application_journal_native_agree","no_provider_or_production_admission")
DENY="DENIED";SUCCESS="RECONCILED_FIXTURE"


class Fixture(q.Fixture):
    def app(self,role,action,task=0,epoch=1,version=1,ledger="primary",*,pin=None,actual_node=None,expected=0):
        cmd=[*self.net.prefix(actual_node or role),*q14.command_for(x.UIDS[role],sys.executable,"-B","-m","deployment.phase21c17_application",
             action,"--root",self.root,"--role",role,"--pin",self.pin if pin is None else pin,
             "--task",task,"--epoch",epoch,"--version",version,"--ledger",ledger)]
        proc=subprocess.run(cmd,cwd=self.root/"src",env=self.env,capture_output=True,timeout=45,umask=0o077)
        require(proc.returncode==expected,"application child "+role+"/"+action+" status "+str(proc.returncode)+" "+proc.stderr.decode(errors="replace")[-240:])
        if expected or action=="create":return None
        row=a.strict(proc.stdout);app.verify_observation(row,self.pub/(role+".pem"),self.c,self.f,self.t);return row

def qualify(commit,binary,out):
    require(Path(out).is_dir() and not any(Path(out).iterdir()),"fresh evidence dir")
    require(os.geteuid()==0 and {name for _,name in socket.if_nameindex()}=={"lo"} and os.getppid()==1,"isolated hosted fixture only")
    for uid in set(x.UIDS.values()):
        for lookup in (pwd.getpwuid,grp.getgrgid):
            try:lookup(uid)
            except KeyError:pass
            else:raise ValueError("fixture principal already assigned")
    net=q.Network();fx=None;passed=[];observations=[]
    def ok(name,condition=True):
        require(condition and name in CASES and name not in passed,"C17 case "+name);passed.append(name)
    try:
        net.setup()
        with tempfile.TemporaryDirectory(prefix="qe17-") as tmp:
            try:
                fx=Fixture(Path(tmp),commit,binary,net)
                for role in (*x.NODES,"operator"):require(fx.run(role,"preflight")==b"READY\n","preflight")
                ok("five_network_nodes_six_principals")
                fx.start("native",first=True);fx.run("floor","floor-init");fx.start("floor");fx.run("authority","init");fx.start("authority")
                for role in ("source","destination"):
                    for ledger in ("primary","replica"):fx.app(role,"create",ledger=ledger)
                fx.app("source","invoke",pin=b.sha(b"wrong network"),expected=3);ok("external_pin_required")
                fx.app("source","invoke",actual_node="destination",expected=3);ok("wrong_node_rejected")
                def call(role,action,task,epoch,version,ledger="primary",want=DENY):
                    row=fx.app(role,action,task,epoch,version,ledger)
                    require(row["status"]==want,"application outcome "+role+"/"+action)
                    observations.append(row)
                    return row
                call("source","legacy",0,1,1);ok("legacy_bypass_denied")
                call("source","loopback",0,1,1);ok("loopback_fallback_denied")
                def snapshot():return (fx.state(),fx.admin("observe"),fx.floor())
                prior=snapshot()
                for r,dest,case in (("source","authority","source_partition_no_worker"),
                                    ("authority","native","native_partition_no_worker"),
                                    ("authority","floor","floor_partition_no_worker")):
                    with net.partition(r,dest):
                        call("source","invoke",0,1,1)
                        require(fx.state()==prior[0] and not (fx.root/"floor/pending.json").exists(),"partition mutated authority")
                    ok(case,snapshot()==prior)
                call("source","invoke",0,1,1,want=SUCCESS)
                ok("source_task_reconciled",fx.state()["version"]==2 and fx.admin("observe")["version"]==2)
                call("source","invoke",0,1,2);ok("source_duplicate_denied")
                call("source","invoke",0,1,2,"replica");ok("source_empty_replica_replay_denied")
                fx.client("operator","drain",1,2,"drain");fx.client("operator","activate",2,2,"activate");ok("drain_activate")
                call("source","invoke",1,3,2);ok("retired_source_denied")
                call("destination","invoke",0,3,2);ok("cross_role_replay_denied")
                barrier=Barrier(2)
                def contender(ledger):
                    barrier.wait(timeout=10)
                    return fx.app("destination","invoke",1,3,2,ledger)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    race=list(pool.map(contender,("primary","replica")))
                observations.extend(race);require(sorted(r["status"] for r in race)==[DENY,SUCCESS],"one global task winner")
                loser=next(r["ledger"] for r in race if r["status"]==DENY)
                ok("destination_replica_concurrent_single_winner",fx.state()["version"]==3 and fx.admin("observe")["version"]==3)
                prior=snapshot()
                with net.partition("authority","floor"):
                    call("destination","invoke",2,3,3,loser)
                ok("destination_floor_partition_no_worker",snapshot()==prior)
                fx.stop("authority");fx.start("authority",fault="after_native")
                ambiguous=call("destination","invoke",2,3,3,loser)
                fx.stop("authority",crash=True);pending=fx.pending();floor=fx.floor();native=fx.admin("observe")
                ok("after_native_crash_no_worker",ambiguous["before_attempts"]==ambiguous["after_attempts"] and
                   floor==prior[2] and fx.state()==prior[0] and native==pending["after"]["native_commitment"])
                fx.run("authority","probe",expected=3);ok("pending_startup_denied")
                fx.run("authority","reconcile","--pending-pin",b.sha(b"wrong"),"--floor-pin",a.digest(floor),expected=3)
                ok("wrong_reconciliation_pin_denied",fx.pending()==pending)
                with net.partition("authority","floor"):
                    fx.run("authority","reconcile","--pending-pin",a.digest(pending),"--floor-pin",a.digest(floor),expected=3)
                    require(fx.pending()==pending,"lost pending intent")
                ok("partitioned_reconciliation_denied")
                resolution=fx.run("authority","reconcile","--pending-pin",a.digest(pending),"--floor-pin",a.digest(floor))
                ok("exact_forward_reconciliation",resolution["decision"]=="FORWARD_RECONCILED" and
                   fx.state()["version"]==4 and not (fx.root/"floor/pending.json").exists() and fx.admin("observe")==native)
                fx.start("authority")
                for ledger in ("primary","replica"):call("destination","invoke",2,3,4,ledger)
                ok("ambiguous_task_retry_denied_both_replicas",fx.admin("observe")==native)
                report=fx.run("authority","report");journal=fx.run("floor","floor-report")
                native=fx.admin("observe")
                ok("signed_application_journal_native_agree")
                ok("no_provider_or_production_admission")
                recovery={"pending":pending,"prior_floor":floor,"observed_native":native,"resolution":resolution}
                for name,obj in (("config",fx.c),("native",fx.m),("floor-binding",fx.f),("network",fx.t),
                      ("authority-report",report),("floor-report",journal),("native-observation",native),
                      ("application-observations",observations),("operator-observations",fx.observations),("recovery",recovery)):
                    q.write(out/(name+".json"),obj)
                for name in ("audit","floor-signing",*a.ROLES):shutil.copyfile(fx.pub/(name+".pem"),out/(name+".pem"))
                require(set(passed)==set(CASES),"case completeness")
                summary={"classification":CLASS,"candidate":commit,"baseline":BASELINE,"c16_summary_pin":C16_SUMMARY_PIN,
                         "network_pin":fx.pin,"cases":sorted(passed),"app_observations":len(observations),
                         "app_completed":2,"owner_vm_acceptance":False,"independent_owner_attested":False,
                         "shared_supervisor":True,"legacy_kv_readiness_change_in_candidate":True,
                         "evidence":{p.name:b.sha(p.read_bytes()) for p in sorted(out.iterdir())},**b.AUTHORITY}
                q.write(out/"summary.json",summary);verify(commit,out,b.sha((out/"summary.json").read_bytes()))
            finally:
                if fx:fx.close()
    finally:net.close()


def verify(commit,out,pin):
    summary=a.read(out/"summary.json")
    require(b.sha(a.regular(out/"summary.json"))==pin and summary["candidate"]==commit and summary["baseline"]==BASELINE
            and summary["classification"]==CLASS and summary["c16_summary_pin"]==C16_SUMMARY_PIN
            and summary["cases"]==sorted(CASES) and summary["app_completed"]==2 and summary["app_observations"]==16
            and summary["owner_vm_acceptance"] is False and summary["independent_owner_attested"] is False
            and summary["shared_supervisor"] is True and summary["legacy_kv_readiness_change_in_candidate"] is True
            and all(type(summary[k]) is type(v) and summary[k]==v for k,v in b.AUTHORITY.items()),"qualification scope")
    names={"config.json","native.json","floor-binding.json","network.json","authority-report.json","floor-report.json",
           "native-observation.json","application-observations.json","operator-observations.json","recovery.json",
           "audit.pem","floor-signing.pem",*[r+".pem" for r in a.ROLES]}
    require(set(summary["evidence"])==names,"evidence inventory")
    for name,v in summary["evidence"].items():require(b.sha(a.regular(out/name))==v,"evidence hash")
    c=a.read(out/"config.json");m=a.read(out/"native.json");f=a.read(out/"floor-binding.json");t=a.read(out/"network.json")
    x.bindings(c,m,f,t);require(c["commit"]==commit and t["scope"]==x.HOSTED and a.digest(t)==summary["network_pin"],"network binding")
    require(b.sha(a.regular(out/"audit.pem"))==c["audit_public_pin"] and b.sha(a.regular(out/"floor-signing.pem"))==f["signer_pin"],"report keys")
    r=o.verify_signed(out/"audit.pem",a.read(out/"authority-report.json"),("classification","network","state","native","floor",*b.AUTHORITY))
    j=o.verify_signed(out/"floor-signing.pem",a.read(out/"floor-report.json"),("classification","binding","state","floor",*b.AUTHORITY))
    state=f15.validate_managed_history(a.validate_state(c,r["state"]));events=state["events"]
    require(r["classification"]=="QE21C16_CROSS_NODE_REPORT_ONLY" and r["network"]==t and j["classification"]=="QE21C15_FLOOR_JOURNAL_ONLY"
            and j["binding"]==f and j["state"]==state and r["floor"]==j["floor"]==f15.committed(c,m,f,state)
            and r["native"]==a.read(out/"native-observation.json")==n.native_expected(c,state)
            and all(r[k]==j[k]==v for k,v in b.AUTHORITY.items()),"signed journal/native match")
    raw=a.read(out/"application-observations.json");require(len(raw)==16,"observation count")
    rows=[app.verify_observation(row,out/(row["scope"]["role"]+".pem"),c,f,t) for row in raw]
    # Racing replicas are deliberately nondeterministic; exactly one can win.
    winner=next(row["ledger"] for row in rows[10:12] if row["status"]==SUCCESS)
    loser="replica" if winner=="primary" else "primary"
    wanted=[("source","legacy",0,1,1,"primary",DENY),("source","loopback",0,1,1,"primary",DENY),
      *[("source","invoke",0,1,1,"primary",DENY)]*3,("source","invoke",0,1,1,"primary",SUCCESS),
      ("source","invoke",0,1,2,"primary",DENY),("source","invoke",0,1,2,"replica",DENY),
      ("source","invoke",1,3,2,"primary",DENY),("destination","invoke",0,3,2,"primary",DENY),
      ("destination","invoke",1,3,2,"primary",SUCCESS if winner=="primary" else DENY),
      ("destination","invoke",1,3,2,"replica",SUCCESS if winner=="replica" else DENY),
      ("destination","invoke",2,3,3,loser,DENY),("destination","invoke",2,3,3,loser,DENY),
      ("destination","invoke",2,3,4,"primary",DENY),("destination","invoke",2,3,4,"replica",DENY)]
    require([(v["scope"]["role"],v["action"],v["task"],v["epoch"],v["version"],v["ledger"],v["status"]) for v in rows]==wanted,"exact application plan")
    previous={};completed=[]
    for row in rows:
        key=(row["scope"]["role"],row["ledger"]);old=previous.get(key)
        if old is not None:
            require(row["before_pin"]==old["after_pin"] and row["before_attempts"]==old["after_attempts"]
                    and row["dispatch"][:len(old["dispatch"])]==old["dispatch"],"ledger continuity")
        else:require(row["before_attempts"]==0,"fresh ledger admission")
        previous[key]=row
        require(all(e in events for e in row["dispatch"]),"unmatched application dispatch")
        if row["status"]==SUCCESS:completed.append(row["dispatch"][-1])
    require([(e["role"],e["request"]["action"],e["result"]) for e in events]==[
        ("source","write","COMMITTED"),("operator","drain","COMMITTED"),("operator","activate","COMMITTED"),
        ("source","write","DENIED"),("destination","write","COMMITTED"),("destination","write","COMMITTED")]
        and completed==[events[0],events[4]] and state["version"]==4 and state["phase"]=="DESTINATION_ACTIVE","exact global dispatch journal")
    ops=a.read(out/"operator-observations.json");require(len(ops)==2,"operator evidence inventory")
    for row,event,label,epoch in zip(ops,events[1:3],("drain","activate"),(1,2)):
        req=q14.request(c,label,epoch,2,label,None)
        require(row["role"]=="operator" and row["request"]==req and row["expected"]=="COMMITTED","operator plan")
        a.check_receipt(c,"operator",req,{"status":200,"response":{"record":event}},row["receipt"],out/"operator.pem")
    recovery=a.read(out/"recovery.json");old=n.reconstruct(c,events[:-1]);pending=n.intent_for(c,m,old,state,events[-1])
    req=p.managed_request(rows[13]["scope"],p.policy(managed=True,network=True)["sha256"],2,3,3)
    require(pending==recovery["pending"] and pending["event"]["request"]==a.public_request(req)
            and recovery["prior_floor"]==f15.committed(c,m,f,old) and recovery["observed_native"]==n.native_expected(c,state)
            and recovery["resolution"]=={"decision":"FORWARD_RECONCILED","pending_pin":a.digest(pending),
                "prior_floor_pin":a.digest(recovery["prior_floor"]),"result_floor_pin":a.digest(f15.committed(c,m,f,state)),
                "native":n.native_expected(c,state)},"exact ambiguous commit reconciliation")
    return {"classification":CLASS,"candidate":commit,"summary_pin":pin,"verified_cases":len(CASES),
            "application_observations":len(rows),"application_completed":len(completed),"native_final_version":state["version"],
            "owner_vm_acceptance":False,**b.AUTHORITY}

def main():
    parser=argparse.ArgumentParser();parser.add_argument("command",choices=("qualify","verify"))
    parser.add_argument("--commit",required=True);parser.add_argument("--binary",type=Path)
    parser.add_argument("--folder",required=True,type=Path);parser.add_argument("--summary-pin")
    args=parser.parse_args()
    if args.command=="qualify":qualify(args.commit,args.binary,args.folder)
    else:print(b.encoded(verify(args.commit,args.folder,args.summary_pin)).decode(),end="")
if __name__=="__main__":main()
