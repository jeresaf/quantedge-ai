"""Real TCP/mTLS loopback rehearsal of C.13 (explicitly not independent VMs)."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a

CASES=(
 "exact_19_case_network_journal","operator_leaf_cannot_impersonate_source",
 "wrong_source_ip_with_valid_source_leaf_denied","untrusted_client_certificate_rejected",
 "authority_leaf_pin_mismatch_rejected","authority_absent_no_offline_grant","active_source_outage_write_has_no_offline_commit",
 "state_only_restore_stale_floor_blocks_listener","live_state_rollback_denied","exact_current_state_reopens_only_destination",
 "per_role_material_not_shared","signed_report_exact_plan_verified",
 "altered_report_rejected_even_with_new_external_pin","wrong_audit_key_pin_rejected",
 "independently_keyed_client_receipts_match_journal","tampered_client_receipt_denied",
 "concurrent_cas_single_winner","actual_process_exit_between_state_and_floor",
 "interrupted_publication_cannot_restart","reinitialized_authority_denied"
)

def keycert(root,name,ca=None,server=False,ip="127.0.0.1"):
    root.mkdir(mode=0o700)
    key=root/"key.pem";cert=root/"leaf.pem";csr=root/"leaf.csr"
    def openssl(*args):
        subprocess.run(["openssl",*map(str,args)],capture_output=True,check=True,timeout=15)
    if ca is None:
        openssl("req","-x509","-newkey","ed25519","-nodes","-keyout",key,"-out",cert,"-days","1",
                "-subj","/CN="+name,"-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
    else:
        openssl("req","-new","-newkey","ed25519","-nodes","-keyout",key,"-out",csr,"-subj","/CN="+name)
        ext=root/"ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="+
                       ("serverAuth\nsubjectAltName=IP:"+ip+"\n" if server else "clientAuth\n"))
        openssl("x509","-req","-in",csr,"-CA",ca[0],"-CAkey",ca[1],"-set_serial",str(secrets.randbits(127)+1),
                "-days","1","-extfile",ext,"-out",cert)
    key.chmod(0o600);return cert,key

def prepare(root,commit):
    ca=keycert(root/"ca","qe13-ca");rogue_ca=keycert(root/"rogue-ca","qe13-rogue")
    pairs={role:keycert(root/role,"qe13-"+role,ca,server=role=="authority") for role in ("authority",*a.ROLES)}
    rogue=keycert(root/"rogue","qe13-untrusted",rogue_ca)
    signer=root/"signer";signer.mkdir(mode=0o700);o.keypair(signer)
    wrong=root/"wrong-signer";wrong.mkdir(mode=0o700);o.keypair(wrong)
    host={r:b.sha(("loopback-fixture-only-"+r).encode()) for r in ("source","destination","authority")}
    c=a.config({"scope":"LOOPBACK","commit":commit,"source_pin":a.digest(a.source_receipt(commit)),
       "run":secrets.token_hex(16),"c12_report_pin":a.C12_REPORT_PIN,"ca_pin":a.cert_pin(ca[0]),
       "audit_public_pin":b.sha((signer/"public.pem").read_bytes()),
       "authority":{"ip":"127.0.0.1","port":a.PORT,"cert_pin":a.cert_pin(pairs["authority"][0]),"host_pin":host["authority"]},
       "clients":{r:{"ip":ip,"cert_pin":a.cert_pin(pairs[r][0]),"host_pin":host["authority" if r=="operator" else r]}
                  for r,ip in zip(a.ROLES,("127.0.0.2","127.0.0.3","127.0.0.1"))}})
    return c,ca,pairs,rogue,signer,wrong

def new_authority(root,c,name):
    state=root/(name+"-state");floor=root/(name+"-floor")
    state.mkdir(mode=0o700);floor.mkdir(mode=0o700)
    engine=a.Authority(c,state,floor);engine.initialize();return engine

def launch(engine,ca,pairs):
    s=a.listener(engine,ca[0],*pairs["authority"])
    thread=threading.Thread(target=s.serve_forever,kwargs={"poll_interval":.02},daemon=True)
    thread.start();return s,thread

def stop(live):
    s,t=live;s.shutdown();s.server_close();t.join(3);a.require(not t.is_alive(),"listener not stopped")

def rejects(fn,errors=(ValueError,)):
    try:fn()
    except errors:return True
    return False

def qualify(commit,out,report_out,pub_out,observations_out,cert_dir):
    b.candidate(commit);rows=[]
    def check(name,condition):
        a.require(condition and name in CASES and name not in rows,"C13 case failed: "+name);rows.append(name)
    with tempfile.TemporaryDirectory(prefix="qe13-") as tmp:
        root=Path(tmp);c,ca,pairs,rogue,signer,wrong=prepare(root,commit)
        engine=new_authority(root,c,"primary")
        live=launch(engine,ca,pairs)
        def client(role,req,conf=None):
            return a.request(conf or c,role,ca[0],*pairs[role],req)
        steps=a.plan(c);old=None;observations=[];partition={};offline={"status":0,"response":{"error":"authority unavailable; no local fallback"}}
        try:
            for index,w in enumerate(steps):
                x=client(w["role"],w["request"])
                a.require(x["status"]==200 and x["response"]["record"]["result"]==w["expected"],w["label"])
                observations.append(a.client_receipt(c,w["role"],w["request"],x,*pairs[w["role"]]))
                if index==3:
                    stop(live);live=None
                    probe=a.partition_probe(c,"source")
                    check("active_source_outage_write_has_no_offline_commit",rejects(lambda:client("source",probe),(OSError,)) and engine.snapshot()["version"]==2)
                    partition["source"]=a.client_receipt(c,"source",probe,offline,*pairs["source"])
                    live=launch(engine,ca,pairs)
                if index==7:old=engine.state.read_bytes()
            report=a.report(engine,signer)
            body=a.verify_report(report,signer/"public.pem",a.digest(report),a.digest(c))
            check("exact_19_case_network_journal",a.verify_plan(body)==19)
            # Deliberate mismatched client cert / IP on actual TLS sockets.
            def raw_probe(identity,ip,request):
                import http.client
                ctx=ssl.create_default_context(cafile=str(ca[0]));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
                ctx.load_cert_chain(*map(str,identity))
                conn=http.client.HTTPSConnection("127.0.0.1",a.PORT,context=ctx,source_address=(ip,0),timeout=3)
                try:
                    conn.request("POST","/v1/execute",body=b.encoded(request),headers={"Content-Type":"application/json"})
                    r=conn.getresponse();r.read();return r.status
                finally:conn.close()
            probe=steps[0]["request"]
            check("operator_leaf_cannot_impersonate_source",raw_probe(pairs["operator"],"127.0.0.2",probe)==403)
            check("wrong_source_ip_with_valid_source_leaf_denied",raw_probe(pairs["source"],"127.0.0.3",probe)==403)
            check("untrusted_client_certificate_rejected",rejects(lambda:raw_probe(rogue,"127.0.0.2",probe),(OSError,ssl.SSLError)))
            bad=dict(c,authority=dict(c["authority"],cert_pin=b.sha(b"wrong-authority")))
            check("authority_leaf_pin_mismatch_rejected",rejects(lambda:client("source",probe,bad)))
            check("per_role_material_not_shared",len({a.cert_pin(x[0]) for x in pairs.values()})==4 and
                  len({b.sha(x[1].read_bytes()) for x in pairs.values()})==4)
        finally:
            if live is not None:stop(live)
        probe=a.partition_probe(c,"destination")
        check("authority_absent_no_offline_grant",rejects(lambda:client("destination",probe),(OSError,)))
        partition["destination"]=a.client_receipt(c,"destination",probe,offline,*pairs["destination"])
        obs={"network_plan":observations,"partition_observations":partition}
        certs={r:pairs[r][0] for r in a.ROLES}
        check("independently_keyed_client_receipts_match_journal",a.verify_observations(body,obs,certs)==21)
        wrong_obs=dict(obs,network_plan=[dict(observations[0],role="destination"),*observations[1:]])
        check("tampered_client_receipt_denied",rejects(lambda:a.verify_observations(body,wrong_obs,certs)))
        current=engine.state.read_bytes()
        # Simulate restoring only the earlier state while retaining the floor.
        a.atomic(engine.state,a.strict(old))
        check("state_only_restore_stale_floor_blocks_listener",rejects(lambda:launch(engine,ca,pairs)))
        a.atomic(engine.state,a.strict(current))
        live=launch(engine,ca,pairs)
        try:
            # Exact-plan journal already captured. Test live rollback and
            # recovery using authenticated source and destination requests.
            a.atomic(engine.state,a.strict(old))
            probe={"nonce":secrets.token_hex(16),"action":"read","epoch":3,"version":3,"value":None}
            check("live_state_rollback_denied",client("destination",probe)["status"]==503)
            a.atomic(engine.state,a.strict(current))
            denied=client("source",dict(probe,nonce=secrets.token_hex(16)))
            admitted=client("destination",dict(probe,nonce=secrets.token_hex(16)))
            check("exact_current_state_reopens_only_destination",denied["response"]["record"]["result"]=="DENIED"
                  and admitted["response"]["record"]["result"]=="READ" and admitted["response"]["record"]["version"]==3)
        finally:stop(live)
        check("signed_report_exact_plan_verified",a.verify_plan(a.verify_report(report,signer/"public.pem",a.digest(report),a.digest(c)))==19)
        bad_report=dict(report,state=dict(report["state"],phase="SOURCE_ACTIVE"))
        check("altered_report_rejected_even_with_new_external_pin",rejects(lambda:a.verify_report(bad_report,signer/"public.pem",a.digest(bad_report),a.digest(c))))
        check("wrong_audit_key_pin_rejected",rejects(lambda:a.verify_report(report,wrong/"public.pem",a.digest(report),a.digest(c))))
        check("reinitialized_authority_denied",rejects(engine.initialize))
        # Actual contention: two valid requests with the same expected version.
        concurrent=new_authority(root,c,"concurrent");live=launch(concurrent,ca,pairs)
        try:
            barrier=threading.Barrier(2)
            def write(i):
                req={"nonce":secrets.token_hex(16),"action":"write","epoch":1,"version":1,"value":"fabricated-"+str(i)*32}
                barrier.wait(timeout=4);return client("source",req)["response"]["record"]["result"]
            with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(write,(1,2)))
            check("concurrent_cas_single_winner",sorted(results)==["CAS_MISMATCH","COMMITTED"] and concurrent.snapshot()["version"]==2)
        finally:stop(live)
        # Real child exits after durable state publication, before floor update.
        crash=new_authority(root,c,"crash")
        cfg=root/"config.json";a.atomic(cfg,c,True)
        command=[sys.executable,"-B","-m","deployment.phase21c13_qualification","fault-child",
                 "--config",str(cfg),"--state-dir",str(crash.state_dir),"--floor-dir",str(crash.floor_dir)]
        p=subprocess.run(command,capture_output=True,timeout=10)
        check("actual_process_exit_between_state_and_floor",p.returncode==97 and a.read(crash.state,True)["version"]==2
              and len(a.read(crash.state,True)["events"])==1 and a.read(crash.floor,True)["version"]==1)
        check("interrupted_publication_cannot_restart",rejects(lambda:launch(crash,ca,pairs)))
        a.require(set(rows)==set(CASES),"case inventory")
        pub=signer/"public.pem"
        Path(report_out).write_bytes(b.encoded(report));Path(pub_out).write_bytes(pub.read_bytes())
        Path(observations_out).write_bytes(b.encoded(obs));Path(cert_dir).mkdir()
        for role,cert in certs.items():shutil.copyfile(cert,Path(cert_dir)/(role+".pem"))
        summary=b.seal({"classification":"PHASE21C13_LOOPBACK_AUTHORITY_REHEARSAL_ONLY","candidate_commit":commit,
            "source_receipt":a.source_receipt(commit),"case_count":len(CASES)+19,"network_plan_cases":19,
            "additional_cases":list(CASES),"report_pin":a.digest(report),"config_pin":a.digest(c),"audit_public_pin":b.sha(pub.read_bytes()),
            "observations_pin":a.digest(obs),"signed_client_observations":21,
            "actual_network":"TLS1.3 loopback TCP; three address bindings, one machine",
            "actual_independent_host_acceptance":False,"actual_native_backend":False,"actual_c1_c2_vm_acceptance":False,
            "production_application_integrated":False,**b.AUTHORITY})
        Path(out).write_bytes(b.encoded(summary))
        return summary

def verify(summary,report,public,commit,summary_pin,obs,cert_dir):
    a.require(a.digest(summary)==summary_pin,"external summary pin")
    body=a.verify_report(report,Path(public),summary["report_pin"],summary["config_pin"])
    a.require(body["config"]["scope"]=="LOOPBACK" and body["config"]["commit"]==commit and a.verify_plan(body)==19,"qualification scope")
    a.require(a.digest(obs)==summary["observations_pin"] and a.verify_observations(body,obs,{r:Path(cert_dir)/(r+".pem") for r in a.ROLES})==21,"signed client observations")
    expected=b.seal({"classification":"PHASE21C13_LOOPBACK_AUTHORITY_REHEARSAL_ONLY","candidate_commit":commit,
            "source_receipt":a.source_receipt(commit),"case_count":len(CASES)+19,"network_plan_cases":19,
            "additional_cases":list(CASES),"report_pin":a.digest(report),"config_pin":a.digest(body["config"]),"audit_public_pin":b.sha(Path(public).read_bytes()),
            "observations_pin":a.digest(obs),"signed_client_observations":21,
            "actual_network":"TLS1.3 loopback TCP; three address bindings, one machine",
            "actual_independent_host_acceptance":False,"actual_native_backend":False,"actual_c1_c2_vm_acceptance":False,
            "production_application_integrated":False,**b.AUTHORITY})
    a.require(b.encoded(summary)==b.encoded(expected),"exact qualification claims")
    return {"classification":"PHASE21C13_PINNED_REHEARSAL_VERIFIED_ONLY","candidate_commit":commit,
            "summary_pin":summary_pin,"case_count":summary["case_count"],"actual_independent_host_acceptance":False,
            **b.AUTHORITY}

def main():
    p=argparse.ArgumentParser();p.add_argument("action",choices=("qualify","verify","fault-child"))
    for n in ("commit","output","report","public","summary","summary-pin","config","state-dir","floor-dir","observations","cert-dir"):p.add_argument("--"+n)
    x=p.parse_args()
    if x.action=="fault-child":
        c=a.config(a.read(x.config));a.require(c["scope"]=="LOOPBACK","fault only in loopback")
        engine=a.Authority(c,x.state_dir,x.floor_dir);engine.after_state_fault=lambda:os._exit(97)
        v=c["clients"]["source"];engine.execute("source",v["ip"],v["cert_pin"],
            {"nonce":secrets.token_hex(16),"action":"write","epoch":1,"version":1,"value":"fabricated-"+"f"*32})
        raise ValueError("fault did not occur")
    if x.action=="qualify":
        for path in (x.output,x.report,x.public,x.observations,x.cert_dir):a.require(not Path(path).exists(),"fresh output required")
        print(b.encoded(qualify(x.commit,x.output,x.report,x.public,x.observations,x.cert_dir)).decode(),end="")
    else:
        a.require(not Path(x.output).exists(),"fresh output required")
        result=verify(a.read(x.summary),a.read(x.report),x.public,x.commit,x.summary_pin,a.read(x.observations),x.cert_dir)
        Path(x.output).write_bytes(b.encoded(result));print(b.encoded(result).decode(),end="")
if __name__=="__main__":main()
