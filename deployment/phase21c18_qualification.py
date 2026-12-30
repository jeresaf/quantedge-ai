"""Cold-start rollback/recovery of the actual cross-network managed fixture."""
import argparse
import os
from pathlib import Path
import pwd
import grp
import shutil
import socket
import tempfile
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c14_native_bridge as n
from deployment import phase21c14_qualification as q14
from deployment import phase21c15_floor as f15
from deployment import phase21c16_network as x
from deployment import phase21c16_qualification as q
from deployment import phase21c17_application as app
from deployment import phase21c17_qualification as q17
from deployment import phase21c18_recovery as cold

require=b.require
BASELINE="1bd1d0376ef50e67edf677f3c615f38741439e4f"
C17_SUMMARY_PIN="55e3482335250fb9b6e36a2e462d272f670d7e52c5646bb8b430479bbe2fa936"
CLASS="QE21C18_HOSTED_CROSS_NODE_COLD_RECOVERY_ONLY"
PROTOCOL="QE21C18_COLD_PROTOCOL_EVIDENCE_ONLY"
CASES=("five_network_nodes_six_principals","source_task_committed","stale_three_cold_captures",
       "operator_drain_activate","destination_task_committed","current_three_cold_captures",
       "wrong_manifest_pin_denied","wrong_checkpoint_pin_denied","tampered_backup_denied",
       "native_only_rollback_blocks_authority","native_only_application_denied",
       "combined_authority_native_rollback_blocks_authority","combined_rollback_application_denied",
       "current_native_authority_restore_exact","floor_only_rollback_blocks_authority",
       "floor_only_application_denied","current_floor_restore_exact","source_replica_replay_denied",
       "destination_replica_replay_denied","fresh_destination_task_after_restore",
       "signed_final_journal_native_agreement","public_evidence_no_store_bytes")
JSON_INVENTORY={"config.json","native.json","floor-binding.json","network.json","checkpoints.json",
                "snapshot-receipts.json","rollback-observations.json","application-observations.json","operator-observations.json"}
CERTS=("front-ca","authority","source","destination","operator","native-ca","native-server","native-bridge",
       "floor-ca","floor-server","floor-client")
SIGNERS=("audit","floor-signing")
FILES=JSON_INVENTORY|{v+".pem" for v in (*CERTS,*SIGNERS)}

def checkpoint(fx):
    return {"authority":fx.run("authority","report"),"floor":fx.run("floor","floor-report"),"native":fx.admin("observe")}

def check_checkpoint(row,c,m,f,t,folder):
    a.exact(row,("authority","floor","native"))
    r=o.verify_signed(folder/"audit.pem",row["authority"],("classification","network","state","native","floor",*b.AUTHORITY))
    j=o.verify_signed(folder/"floor-signing.pem",row["floor"],("classification","binding","state","floor",*b.AUTHORITY))
    s=f15.validate_managed_history(a.validate_state(c,r["state"]))
    require(r["classification"]=="QE21C16_CROSS_NODE_REPORT_ONLY" and r["network"]==t
            and j["classification"]=="QE21C15_FLOOR_JOURNAL_ONLY" and j["binding"]==f and j["state"]==s
            and r["floor"]==j["floor"]==f15.committed(c,m,f,s)
            and r["native"]==row["native"]==n.native_expected(c,s)
            and all(type(r[k]) is type(v) and type(j[k]) is type(v) and r[k]==j[k]==v for k,v in b.AUTHORITY.items()),"signed checkpoint disagreement")
    return s

def verify_protocol(out,commit,network_pin,scope):
    """Verify exact public protocol, without asserting physical owner custody."""
    require(scope in (x.HOSTED,x.OWNER) and a.pin(network_pin),"protocol scope")
    c=a.read(out/"config.json");m=a.read(out/"native.json");f=a.read(out/"floor-binding.json");t=a.read(out/"network.json")
    x.bindings(c,m,f,t);require(t["scope"]==scope and c["commit"]==commit and a.digest(t)==network_pin,"network/commit pin")
    pins={"front-ca":c["ca_pin"],"authority":c["authority"]["cert_pin"],**{r:v["cert_pin"] for r,v in c["clients"].items()},
          "native-ca":m["native_ca_pin"],"native-server":m["native_server_pin"],"native-bridge":m["native_bridge_pin"],
          "floor-ca":f["ca_pin"],"floor-server":f["server_pin"],"floor-client":f["client_pin"]}
    require(set(pins)==set(CERTS) and all(a.cert_pin(out/(r+".pem"))==pin for r,pin in pins.items()),"public certificate pin")
    require(b.sha(a.regular(out/"audit.pem"))==c["audit_public_pin"] and b.sha(a.regular(out/"floor-signing.pem"))==f["signer_pin"],"public signing pins")
    all_cp=a.read(out/"checkpoints.json");a.exact(all_cp,("stale","current","final"))
    states={k:check_checkpoint(v,c,m,f,t,out) for k,v in all_cp.items()}
    stale,current,final=(states[k] for k in ("stale","current","final"));events=final["events"]
    require([(e["role"],e["request"]["action"],e["result"]) for e in events]==[
        ("source","write","COMMITTED"),("operator","drain","COMMITTED"),("operator","activate","COMMITTED"),
        ("destination","write","COMMITTED"),("destination","write","COMMITTED")]
        and stale["events"]==events[:1] and current["events"]==events[:4]
        and (stale["version"],current["version"],final["version"])==(2,3,4)
        and stale["phase"]=="SOURCE_ACTIVE" and current["phase"]==final["phase"]=="DESTINATION_ACTIVE","exact cold checkpoint history")
    cpins={k:a.digest(v) for k,v in states.items()}
    snapshots=a.read(out/"snapshot-receipts.json");require(type(snapshots) is list and len(snapshots)==6,"snapshot inventory")
    lookup={}
    for row,key in zip(snapshots,[(label,role) for label in cold.LABELS for role in cold.ROLES]):
        a.exact(row,("classification","role","label","network_pin","checkpoint_pin","manifest_pin","tree_pin","files","bytes"))
        require(row["classification"]==cold.RECEIPT and (row["label"],row["role"])==key
                and row["network_pin"]==network_pin and row["checkpoint_pin"]==cpins[key[0]]
                and a.pin(row["manifest_pin"]) and a.pin(row["tree_pin"])
                and type(row["files"]) is int and 1<=row["files"]<=cold.MAX_FILES
                and type(row["bytes"]) is int and 0<row["bytes"]<=cold.MAX_TOTAL,"snapshot receipt")
        lookup[key]=row["manifest_pin"]
    require(len(set(lookup.values()))==6,"snapshot pin reuse")
    trials=a.read(out/"rollback-observations.json");require(len(trials)==5,"rollback trials")
    plan=[("native-stale",("native",),"stale","current","current",3),
          ("native-authority-stale",("authority",),"stale","stale","current",3),
          ("native-authority-current",("native","authority"),"current","current","current",0),
          ("floor-stale",("floor",),"stale","current","stale",3),
          ("floor-current",("floor",),"current","current","current",0)]
    for trial,(name,roles,label,auth,fl,code) in zip(trials,plan):
        a.exact(trial,("case","restored","authority_state_pin","native","floor_report","probe_status"))
        native_label="stale" if name in ("native-stale","native-authority-stale") else "current"
        require(trial["case"]==name and trial["restored"]=={role:lookup[(label,role)] for role in roles}
                and trial["authority_state_pin"]==cpins[auth] and trial["native"]==all_cp[native_label]["native"]
                and trial["floor_report"]==all_cp[fl]["floor"] and type(trial["probe_status"]) is int
                and trial["probe_status"]==code,"rollback observation mismatch")
    raw=a.read(out/"application-observations.json");require(len(raw)==8,"application observations")
    rows=[app.verify_observation(row,out/(row["scope"]["role"]+".pem"),c,f,t) for row in raw]
    plan=[("source",0,1,1,"primary",q17.SUCCESS),("destination",1,3,2,"primary",q17.SUCCESS),
          ("destination",2,3,3,"primary",q17.DENY),("source",2,1,2,"primary",q17.DENY),
          ("destination",2,3,3,"primary",q17.DENY),("source",0,3,3,"replica",q17.DENY),
          ("destination",1,3,3,"replica",q17.DENY),("destination",2,3,3,"primary",q17.SUCCESS)]
    require(all(row["action"]=="invoke" for row in rows) and
            [(v["scope"]["role"],v["task"],v["epoch"],v["version"],v["ledger"],v["status"]) for v in rows]==plan,"application plan")
    last={};success=[]
    for row in rows:
        key=(row["scope"]["role"],row["ledger"]);old=last.get(key)
        if old is None:require(row["before_attempts"]==0,"initial ledger")
        else:require(old["after_pin"]==row["before_pin"] and old["after_attempts"]==row["before_attempts"]
                     and row["dispatch"][:len(old["dispatch"])]==old["dispatch"],"ledger continuity")
        require(all(v in events for v in row["dispatch"]),"unmatched managed dispatch")
        if row["status"]==q17.SUCCESS:success.append(row["dispatch"][-1])
        last[key]=row
    require(success==[events[0],events[3],events[4]],"exact worker journal")
    ops=a.read(out/"operator-observations.json");require(len(ops)==2,"operator inventory")
    for row,event,label,epoch in zip(ops,events[1:3],("drain","activate"),(1,2)):
        req=q14.request(c,label,epoch,2,label,None)
        require(row["role"]=="operator" and row["request"]==req and row["expected"]=="COMMITTED","operator plan")
        a.check_receipt(c,"operator",req,{"status":200,"response":{"record":event}},row["receipt"],out/"operator.pem")
    return {"classification":PROTOCOL,"candidate":commit,"scope":scope,"network_pin":network_pin,
            "checkpoints":cpins,"snapshots":len(snapshots),"rollback_trials":len(trials),"application_observations":len(rows),
            "application_completed":len(success),"native_final_version":final["version"],"journal_events":len(events),**b.AUTHORITY}

def hashes(out):return {name:b.sha(a.regular(out/name)) for name in sorted(FILES)}

def verify(commit,out,pin):
    summary=a.read(out/"summary.json")
    require(b.sha(a.regular(out/"summary.json"))==pin,"external hosted summary pin")
    proof=verify_protocol(out,commit,summary["network_pin"],x.HOSTED)
    require(summary=={"classification":CLASS,"candidate":commit,"baseline":BASELINE,"c17_summary_pin":C17_SUMMARY_PIN,
            "network_pin":proof["network_pin"],"cases":sorted(CASES),"owner_vm_acceptance":False,"shared_supervisor":True,
            "protocol":proof,"evidence":hashes(out),**b.AUTHORITY},"hosted summary mismatch")
    require({p.name for p in out.iterdir()}==FILES|{"summary.json"},"exact hosted evidence inventory")
    return {"classification":CLASS,"candidate":commit,"summary_pin":pin,"verified_cases":len(CASES),
            "owner_vm_acceptance":False,**{k:proof[k] for k in ("snapshots","rollback_trials","application_observations","application_completed","native_final_version","journal_events")},**b.AUTHORITY}

def qualify(commit,binary,out):
    require(Path(out).is_dir() and not any(Path(out).iterdir()),"fresh evidence directory")
    require(os.geteuid()==0 and {name for _,name in socket.if_nameindex()}=={"lo"} and os.getppid()==1,"isolated fixture only")
    for uid in set(x.UIDS.values()):
        for lookup in (pwd.getpwuid,grp.getgrgid):
            try:lookup(uid)
            except KeyError:pass
            else:raise ValueError("fixture UID assigned")
    net=q.Network();fx=None;passed=[];observations=[];snapshots=[];trials=[];checkpoints={}
    def ok(case,condition=True):require(condition and case in CASES and case not in passed,"C18 "+case);passed.append(case)
    try:
        net.setup()
        with tempfile.TemporaryDirectory(prefix="qe18-") as tmp:
            try:
                fx=q17.Fixture(Path(tmp),commit,binary,net)
                for role in (*x.NODES,"operator"):require(fx.run(role,"preflight")==b"READY\n","role preflight")
                ok("five_network_nodes_six_principals")
                fx.start("native",first=True);fx.run("floor","floor-init");fx.start("floor");fx.run("authority","init");fx.start("authority")
                for role in ("source","destination"):
                    for ledger in ("primary","replica"):fx.app(role,"create",ledger=ledger)
                def invoke(role,task,epoch,version,ledger="primary",want=q17.DENY):
                    row=fx.app(role,"invoke",task,epoch,version,ledger);require(row["status"]==want,"app result")
                    observations.append(row);return row
                backup=fx.root/"cold-private";backup.mkdir(mode=0o700)
                def cp(label):
                    checkpoints[label]=checkpoint(fx);return a.digest(fx.state())
                def capture(label,state_pin):
                    # Stop every writer before copying. Root fixture storage
                    # stays private; independent owner must do this per guest.
                    fx.stop("authority");fx.stop("native");fx.stop("floor")
                    for role in cold.ROLES:
                        require(role not in fx.procs,"active writer")
                        snapshots.append(cold.capture(cold.source_for(fx.root,role),backup/(label+"-"+role),role,label,fx.pin,state_pin))
                    fx.start("native");fx.start("floor");fx.start("authority")
                def saved(label,role):return next(row for row in snapshots if row["label"]==label and row["role"]==role)
                def cp_pin(label):return saved(label,"native")["checkpoint_pin"]
                invoke("source",0,1,1,want=q17.SUCCESS);ok("source_task_committed")
                capture("stale",cp("stale"));ok("stale_three_cold_captures")
                fx.client("operator","drain",1,2,"drain");fx.client("operator","activate",2,2,"activate");ok("operator_drain_activate")
                invoke("destination",1,3,2,want=q17.SUCCESS);ok("destination_task_committed")
                capture("current",cp("current"));ok("current_three_cold_captures")
                current=saved("current","native");source=backup/"current-native"
                for case,mp,cpin in (("wrong_manifest_pin_denied",b.sha(b"invalid"),current["checkpoint_pin"]),
                                      ("wrong_checkpoint_pin_denied",current["manifest_pin"],b.sha(b"invalid"))):
                    target=backup/("staged-"+case)
                    try:cold.stage(source,target,"native","current",fx.pin,cpin,mp)
                    except ValueError:ok(case,not target.exists())
                    else:raise ValueError("invalid snapshot staging allowed")
                # Tamper only a disposable copy, never a retained backup.
                tamper=backup/"tampered";shutil.copytree(source,tamper);victim=next(p for p in (tamper/"tree").rglob("*") if p.is_file())
                with victim.open("ab") as fd:fd.write(b"tamper")
                try:cold.stage(tamper,backup/"bad-stage","native","current",fx.pin,current["checkpoint_pin"],current["manifest_pin"])
                except ValueError:ok("tampered_backup_denied",not (backup/"bad-stage").exists())
                else:raise ValueError("tampered backup staged")
                fx.stop("authority")
                def restore(role,label):
                    require(role not in fx.procs,"writer not stopped")
                    row=saved(label,role);target=cold.source_for(fx.root,role);stage=target.with_name(target.name+"-stage")
                    cold.stage(backup/(label+"-"+role),stage,role,label,fx.pin,row["checkpoint_pin"],row["manifest_pin"],x.UIDS[role])
                    # Hosted disposable supervisor only. Owner CLI never replaces live data.
                    retired=backup/("retired-"+str(len(list(backup.iterdir()))))
                    os.rename(target,retired);os.rename(stage,target);cold.fsync_dir(target.parent)
                    return row["manifest_pin"]
                def observe(name,restored,code):
                    result=fx.run("authority","probe",expected=code)
                    if code==0:require(result["version"]==3,"current probe version")
                    trials.append({"case":name,"restored":restored,"authority_state_pin":a.digest(fx.state()),
                        "native":fx.admin("observe"),"floor_report":fx.run("floor","floor-report"),"probe_status":code})
                fx.stop("native");mp=restore("native","stale");fx.start("native")
                observe("native-stale",{"native":mp},3);ok("native_only_rollback_blocks_authority")
                invoke("destination",2,3,3);ok("native_only_application_denied")
                mp=restore("authority","stale");observe("native-authority-stale",{"authority":mp},3)
                ok("combined_authority_native_rollback_blocks_authority")
                invoke("source",2,1,2);ok("combined_rollback_application_denied")
                fx.stop("native");mps={"native":restore("native","current"),"authority":restore("authority","current")};fx.start("native")
                observe("native-authority-current",mps,0);ok("current_native_authority_restore_exact")
                fx.stop("floor");mp=restore("floor","stale");fx.start("floor")
                observe("floor-stale",{"floor":mp},3);ok("floor_only_rollback_blocks_authority")
                invoke("destination",2,3,3);ok("floor_only_application_denied")
                fx.stop("floor");mp=restore("floor","current");fx.start("floor")
                observe("floor-current",{"floor":mp},0);ok("current_floor_restore_exact")
                fx.start("authority")
                invoke("source",0,3,3,"replica");ok("source_replica_replay_denied")
                invoke("destination",1,3,3,"replica");ok("destination_replica_replay_denied")
                invoke("destination",2,3,3,want=q17.SUCCESS);cp("final");ok("fresh_destination_task_after_restore")
                for name,obj in (("config",fx.c),("native",fx.m),("floor-binding",fx.f),("network",fx.t),
                      ("checkpoints",checkpoints),("snapshot-receipts",snapshots),("rollback-observations",trials),
                      ("application-observations",observations),("operator-observations",fx.observations)):
                    q.write(out/(name+".json"),obj)
                for name in (*CERTS,*SIGNERS):shutil.copyfile(fx.pub/(name+".pem"),out/(name+".pem"))
                proof=verify_protocol(out,commit,fx.pin,x.HOSTED);ok("signed_final_journal_native_agreement")
                ok("public_evidence_no_store_bytes",{p.name for p in out.iterdir()}==FILES)
                require(set(passed)==set(CASES),"case completeness")
                q.write(out/"summary.json",{"classification":CLASS,"candidate":commit,"baseline":BASELINE,
                    "c17_summary_pin":C17_SUMMARY_PIN,"network_pin":fx.pin,"cases":sorted(passed),"owner_vm_acceptance":False,
                    "shared_supervisor":True,"protocol":proof,"evidence":hashes(out),**b.AUTHORITY})
                verify(commit,out,b.sha((out/"summary.json").read_bytes()))
            finally:
                if fx:fx.close()
    finally:net.close()

def main():
    p=argparse.ArgumentParser();p.add_argument("command",choices=("qualify","verify"));p.add_argument("--commit",required=True)
    p.add_argument("--binary",type=Path);p.add_argument("--folder",required=True,type=Path);p.add_argument("--summary-pin")
    args=p.parse_args()
    if args.command=="qualify":qualify(args.commit,args.binary,args.folder)
    else:print(b.encoded(verify(args.commit,args.folder,args.summary_pin)).decode(),end="")
if __name__=="__main__":main()
