"""Hosted cross-network-namespace qualification using real OpenBao and TLS.

Root is the fixture supervisor, not an independent owner. No external route,
production identity, provider credential, or actual provider request is used.
"""
import argparse
from contextlib import contextmanager
import json
import os
import pwd
import grp
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import secrets

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c13_qualification as q13
from deployment import phase21c14_native_bridge as n
from deployment import phase21c14_qualification as q14
from deployment import phase21c15_floor as f15
from deployment import phase21c16_network as x

require=b.require
CASES=("five_distinct_network_namespaces","no_external_routes","six_capability_free_principals",
       "front_mtls_native_cas_remote_floor","source_direct_native_denied","source_direct_floor_denied",
       "destination_direct_native_denied","destination_direct_floor_denied","source_partition_no_write",
       "native_partition_no_write","floor_partition_no_write","native_fails_closed_on_restart",
       "floor_fails_closed_on_restart","native_restart_retains_commitment","floor_restart_retains_journal",
       "drain_activate_retire_source","destination_commits","partition_after_native_pending_recovery",
       "wrong_reconciliation_pin_denied","final_signed_floor_authority_agreement","signed_client_receipts_match_journal")
OFFLINE=q14.OFFLINE


class Network:
    def __init__(self):
        self.procs={};self.bridge=False
    def cmd(self,*args,role=None,check=True,**kw):
        return subprocess.run([*self.prefix(role),*map(str,args)],check=check,capture_output=True,timeout=15,**kw)
    def prefix(self,role):
        return ["nsenter","--target",str(self.procs[x.node(role)].pid),"--net","--"] if role is not None else []
    def setup(self):
        require(os.geteuid()==0 and socket.if_nameindex()==[(1,"lo")] and os.getppid()==1,
                "root isolated outer PID/network namespace required")
        self.cmd("ip","link","add","qe16br","type","bridge"); self.bridge=True; self.cmd("ip","link","set","qe16br","up")
        for i,role in enumerate(x.NODES):
            p=subprocess.Popen(["unshare","--net","--","sleep","3600"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.procs[role]=p
            for _ in range(100):
                if p.poll() is None and os.stat(f"/proc/{p.pid}/ns/net").st_ino!=os.stat("/proc/self/ns/net").st_ino:break
                time.sleep(.02)
            else:raise ValueError("child namespace unavailable")
            host=f"qe16v{i}"; peer=f"qe16p{i}"
            self.cmd("ip","link","add",host,"type","veth","peer","name",peer)
            self.cmd("ip","link","set",host,"master","qe16br"); self.cmd("ip","link","set",host,"up")
            self.cmd("ip","link","set",peer,"netns",str(p.pid))
            self.cmd("ip","link","set",peer,"name","qe0",role=role)
            self.cmd("sysctl","-qw","net.ipv6.conf.all.disable_ipv6=1",role=role)
            self.cmd("sysctl","-qw","net.ipv6.conf.default.disable_ipv6=1",role=role)
            self.cmd("ip","link","set","lo","up",role=role)
            self.cmd("ip","addr","add",x.IPS[role]+"/24","dev","qe0",role=role)
            self.cmd("ip","link","set","qe0","up",role=role)
            self.cmd("iptables-restore",role=role,input=x.firewall_rules(role).encode())
    def pin(self,role,run):
        result=self.cmd(sys.executable,"-B","-m","deployment.phase21c16_network","identity","--scope",x.HOSTED,"--run",run,role=role)
        return result.stdout.decode().strip()
    @contextmanager
    def partition(self,source,dest):
        args=("-d",x.IPS[dest],"-j","DROP")
        self.cmd("iptables","-I","OUTPUT","1",*args,role=source)
        try:yield
        finally:self.cmd("iptables","-D","OUTPUT",*args,role=source)
    def close(self):
        for p in self.procs.values():
            if p.poll() is None:p.terminate();p.wait(timeout=5)
        if self.bridge:self.cmd("ip","link","del","qe16br",check=False)


def write(path,obj,mode=0o444):
    path.write_bytes(b.encoded(obj));path.chmod(mode)


def materialize(root,commit,binary,hosts,run,scope):
    """Disposable hosted provisioning only. Owner operators generate local keys."""
    require(scope==x.HOSTED,"hosted provisioning only")
    root.chmod(0o755)
    pub=root/"public";pub.mkdir(mode=0o755)
    ca=q13.keycert(root/"ca","qe16-front-ca")
    pairs={r:q13.keycert(root/r,"qe16-"+r,ca,server=r=="authority",ip=x.IPS[x.node(r)]) for r in ("authority",*a.ROLES)}
    signer=root/"signer";signer.mkdir(mode=0o700);o.keypair(signer)
    nc=q13.keycert(root/"native-ca","qe16-native-ca")
    native=q13.keycert(root/"native","qe16-native",nc,server=True,ip=x.IPS["native"])
    bridge=q13.keycert(root/"bridge",n.ROLE,nc)
    admin=q13.keycert(root/"native-admin","qe16-native-admin",nc)
    fc=q13.keycert(root/"floor-ca","qe16-floor-ca")
    fs=q13.keycert(root/"floor-server","qe16-floor-server",fc,server=True,ip=x.IPS["floor"])
    fcl=q13.keycert(root/"floor-client","qe16-floor-client",fc)
    fsign=root/"floor-signer";fsign.mkdir(mode=0o700);o.keypair(fsign)
    c=a.config({"scope":"OWNER_VM","commit":commit,"source_pin":a.digest(a.source_receipt(commit)),
                "run":run,"c12_report_pin":a.C12_REPORT_PIN,"ca_pin":a.cert_pin(ca[0]),
                "audit_public_pin":b.sha((signer/"public.pem").read_bytes()),
                "authority":{"ip":x.IPS["authority"],"port":a.PORT,"cert_pin":a.cert_pin(pairs["authority"][0]),"host_pin":hosts["authority"]},
                "clients":{r:{"ip":x.IPS[x.node(r)],"host_pin":hosts[x.node(r)],"cert_pin":a.cert_pin(pairs[r][0])} for r in a.ROLES}})
    pin=a.digest(x.source_receipt(commit))
    m={"classification":"QE21C16_NATIVE_NETWORK_BINDING_V1","config_pin":a.digest(c),"source_pin":pin,
       "candidate":commit,"c13_report_pin":n.C13_REPORT_PIN,"binary_sha256":q14.binary_hash(binary),"release":n.VERSION,
       "endpoint":{"ip":x.IPS["native"],"port":n.PORT},"mount":n.MOUNT,"auth_mount":n.AUTH,
       "native_ca_pin":a.cert_pin(nc[0]),"native_server_pin":a.cert_pin(native[0]),"native_bridge_pin":a.cert_pin(bridge[0])}
    f={"classification":"QE21C16_REMOTE_FLOOR_BINDING_V1","config_pin":a.digest(c),"native_binding_pin":a.digest(m),
       "source_pin":pin,"c14_summary_pin":f15.C14_REPORT_PIN,"endpoint":{"ip":x.IPS["floor"],"port":f15.PORT},
       "ca_pin":a.cert_pin(fc[0]),"server_pin":a.cert_pin(fs[0]),"client_pin":a.cert_pin(fcl[0]),
       "signer_pin":b.sha((fsign/"public.pem").read_bytes())}
    t={"classification":"QE21C16_PRIVATE_NETWORK_BINDING_V1","scope":scope,"candidate":commit,"source_pin":pin,
       "c15_summary_pin":x.C15_SUMMARY_PIN,"config_pin":a.digest(c),
       "nodes":{r:{"ip":x.IPS[r],"host_pin":hosts[r]} for r in x.NODES},"native_binding_pin":a.digest(m),"floor_binding_pin":a.digest(f)}
    x.bindings(c,m,f,t)
    for name,obj in (("config",c),("native",m),("floor-binding",f),("network",t)):write(pub/(name+".json"),obj)
    for name,src in (("front-ca",ca[0]),("native-ca",nc[0]),("floor-ca",fc[0]),("floor-signing",fsign/"public.pem"),
                     ("audit",signer/"public.pem"),("native-bridge",bridge[0]),("native-server",native[0]),("floor-server",fs[0]),("floor-client",fcl[0]),
                     *((r,p[0]) for r,p in pairs.items())):
        shutil.copyfile(src,pub/(name+".pem"));(pub/(name+".pem")).chmod(0o444)
    for name in ("state","floor","custody"):(root/name).mkdir(mode=0o700)
    for name,uid in [(r,x.UIDS[r]) for r in a.ROLES]+[(r,x.UIDS["authority"]) for r in ("authority","bridge","signer","state","floor","floor-client")]+[(r,x.UIDS["floor"]) for r in ("custody","floor-server","floor-signer")]:
        q14.own_tree(root/name,uid)
    store=root/"native/store";store.mkdir(mode=0o700)
    (root/"native/audit.jsonl").touch(mode=0o600)
    conf=root/"native/server.hcl";ip=x.IPS["native"]
    conf.write_text(f'''ui = false
cluster_addr = "https://{ip}:18425"
unsafe_allow_api_audit_creation = true
api_addr = "https://{ip}:{n.PORT}"
storage "raft" {{
 path = "{store}"
 node_id = "qe21c16-single"
 performance_multiplier = 1
}}
listener "tcp" {{
 address = "{ip}:{n.PORT}"
 cluster_address = "{ip}:18425"
 tls_cert_file = "{native[0]}"
 tls_key_file = "{native[1]}"
 tls_min_version = "tls13"
 tls_require_and_verify_client_cert = true
 tls_client_ca_file = "{pub/"native-ca.pem"}"
}}
''')
    q14.own_tree(root/"native",x.UIDS["native"])
    exe=pub/"bao";shutil.copyfile(binary,exe);exe.chmod(0o555)
    require(q14.binary_hash(exe)==m["binary_sha256"],"native binary copy")
    return c,m,f,t


def admin(root,action):
    """Root supervisor runs only inside the native hosted namespace."""
    pub=root/"public"; c=a.read(pub/"config.json");m=a.read(pub/"native.json");t=a.read(pub/"network.json")
    require(os.geteuid()==0 and t["scope"]==x.HOSTED and x.identity_pin(c["run"],x.HOSTED)==t["nodes"]["native"]["host_pin"],"native admin boundary")
    ctx=n.client_context(pub/"native-ca.pem",root/"native-admin/leaf.pem",root/"native-admin/key.pem")
    secret=root/"native-admin/session.json"
    session=a.read(secret,True) if secret.exists() else None
    def call(method,path,body=None,auth=True,want=(200,204)):
        status,obj=x.transport(ctx,m["native_server_pin"],m["endpoint"],x.IPS["native"],method,path,session["root_token"] if auth else None,body)
        require(status in want,"native API status "+str(status)+" "+path);return obj
    if action in ("init","unseal"):
        for _ in range(150):
            try:
                status,obj=x.transport(ctx,m["native_server_pin"],m["endpoint"],x.IPS["native"],"GET","/sys/health")
                if status==(501 if action=="init" else 503):break
            except (OSError,ValueError):pass
            time.sleep(.1)
        else:raise ValueError("native startup refused")
        if action=="init":
            obj=call("PUT","/sys/init",{"secret_shares":1,"secret_threshold":1},False)
            session={"root_token":obj["root_token"],"unseal":obj["keys_base64"][0]};a.atomic(secret,session,True)
        require(call("PUT","/sys/unseal",{"key":session["unseal"]},False)["sealed"] is False,"native unseal")
        for _ in range(150):
            status,obj=x.transport(ctx,m["native_server_pin"],m["endpoint"],x.IPS["native"],"GET","/sys/health")
            if status==200 and obj["sealed"] is False:break
            time.sleep(.1)
        else:raise ValueError("native not active")
        if action=="init":
            call("PUT","/sys/audit/qe16-file",{"type":"file","options":{"file_path":str(root/"native/audit.jsonl"),"log_raw":"false"}})
            call("POST","/sys/mounts/"+n.MOUNT,{"type":"kv","options":{"version":"2"}})
            for _ in range(50):
                code,_=x.transport(ctx,m["native_server_pin"],m["endpoint"],x.IPS["native"],"GET","/"+n.MOUNT+"/config",session["root_token"])
                if code==200:break
                require(code in (400,404),"unexpected KV status");time.sleep(.1)
            else:raise ValueError("KV mount unavailable")
            call("POST","/"+n.MOUNT+"/config",{"cas_required":True})
            require(call("GET","/"+n.MOUNT+"/config")["data"]["cas_required"] is True,"native CAS requirement")
            call("PUT","/sys/policies/acl/"+n.POLICY,{"policy":json.dumps({"path":{n.DATA.lstrip("/") : {"capabilities":["read","create","update"]}}})})
            call("POST","/sys/auth/"+n.AUTH,{"type":"cert"})
            call("POST","/auth/"+n.AUTH+"/certs/"+n.ROLE,{"certificate":(pub/"native-bridge.pem").read_text(),
                 "allowed_common_names":[n.ROLE],"token_policies":[n.POLICY],"token_no_default_policy":True,
                 "token_ttl":"600s","token_max_ttl":"600s","token_explicit_max_ttl":"600s","token_type":"service",
                 "token_bound_cidrs":[x.IPS["authority"]+"/32"]})
            call("POST",n.DATA,{"options":{"cas":0},"data":{"fixture":a.GENESIS_VALUE,"run":c["run"],"transaction":a.ZERO}})
    elif action=="observe":print(b.encoded(n.observation(call("GET",n.DATA),c["run"])).decode(),end="")


class Fixture:
    def __init__(self,root,commit,binary,net):
        self.root=root;self.net=net;self.procs={};self.logs=[];self.observations=[]
        run=secrets.token_hex(16)
        self.c,self.m,self.f,self.t=materialize(root,commit,binary,{r:net.pin(r,run) for r in x.NODES},run,x.HOSTED)
        self.pin=a.digest(self.t);self.pub=root/"public"
        source=root/"src";source.mkdir(mode=0o755)
        base=Path(__file__).resolve().parents[1]
        for name in x.SRC:
            target=source/name;target.parent.mkdir(parents=True,exist_ok=True);target.parent.chmod(0o755)
            shutil.copyfile(base/name,target);target.chmod(0o444)
        self.env={"PATH":str(Path(sys.executable).parent)+":/usr/sbin:/usr/bin:/bin","HOME":str(root),
                  "PYTHONPATH":str(source),"PYTHONDONTWRITEBYTECODE":"1","LANG":"C"}
    def cmd(self,role,act,*args):
        return [*self.net.prefix(role),*q14.command_for(x.UIDS[role],sys.executable,"-B","-m","deployment.phase21c16_network",act,
                "--root",self.root,"--pin",self.pin,"--role",role,*args)]
    def run(self,role,act,*args,obj=None,expected=0):
        p=subprocess.run(self.cmd(role,act,*args),input=None if obj is None else b.encoded(obj),capture_output=True,env=self.env,cwd=self.root/"src",timeout=45,umask=0o077)
        require(p.returncode==expected,f"{role}/{act}: {p.returncode} "+p.stderr.decode(errors="replace")[-200:])
        return a.strict(p.stdout) if p.stdout.startswith(b"{") else p.stdout
    def admin(self,action):
        p=subprocess.run([*self.net.prefix("native"),sys.executable,"-B","-m","deployment.phase21c16_qualification","native-admin",
                          "--root",self.root,"--action",action],capture_output=True,env=self.env,cwd=self.root/"src",timeout=60,umask=0o077)
        require(p.returncode==0,"native admin "+action+" failed: "+p.stderr.decode(errors="replace")[-220:])
        return a.strict(p.stdout) if p.stdout.startswith(b"{") else None
    def start(self,role,fault=None,first=False):
        require(role not in self.procs,"service already started")
        if role=="native":
            log=(self.root/("bao-log-"+str(len(self.logs)))).open("wb");self.logs.append(log)
            p=subprocess.Popen([*self.net.prefix(role),*q14.command_for(x.UIDS[role],self.pub/"bao","server","-config",self.root/"native/server.hcl")],
                               stdin=subprocess.DEVNULL,stdout=log,stderr=log,env=self.env,cwd=self.root/"native")
            self.procs[role]=p
            self.admin("init" if first else "unseal")
        else:
            p=subprocess.Popen(self.cmd(role,"floor-serve" if role=="floor" else "serve",*(("--fault",fault) if fault else ())),
                               stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=self.env,cwd=self.root/"src",umask=0o077)
            self.procs[role]=p
            require(select.select([p.stdout],[],[],20)[0] and p.stdout.readline(32)==b"READY\n" and p.poll() is None,
                    "service startup "+role)
        q14.uid_check(p.pid,x.UIDS[role])
    def stop(self,role,crash=False):
        p=self.procs.pop(role)
        if crash:require(p.wait(timeout=15)==97,"fault did not exit")
        else:
            require(p.poll() is None,"service not running");p.terminate();require(p.wait(timeout=15) in (0,-signal.SIGTERM),"service stop")
        for stream in (p.stdout,p.stderr):
            if stream:stream.close()
    def client(self,role,label,epoch,version,action="write",want="COMMITTED"):
        req=q14.request(self.c,label,epoch,version,action,"fabricated-"+b.sha(label.encode())[:32] if action=="write" else None)
        row=self.run(role,"client",obj=req);out=row["outcome"]
        a.check_receipt(self.c,role,req,out,row,self.pub/(role+".pem"))
        if want=="unavailable":require(out==OFFLINE or out=={"status":503,"response":{"error":"authority unavailable"}},"not fail closed")
        else:require(out["status"]==200 and out["response"]["record"]["result"]==want,"unexpected authority result")
        self.observations.append({"role":role,"request":req,"expected":want,"receipt":row})
        return row
    def floor(self):
        return self.run("floor","floor-report")["floor"]
    def state(self):
        return a.read(self.root/"state/state.json")
    def pending(self):
        return a.read(self.root/"floor/pending.json")
    def close(self):
        for p in self.procs.values():
            if p.poll() is None:p.kill();p.wait(timeout=10)
            for stream in (p.stdout,p.stderr):
                if stream:stream.close()
        for log in self.logs:log.close()


def qualify(commit,binary,out):
    require(Path(out).is_dir() and not any(Path(out).iterdir()),"fresh evidence dir")
    require(os.geteuid()==0 and {v for _,v in socket.if_nameindex()}=={"lo"} and os.getppid()==1,"isolated fixture only")
    for uid in set(x.UIDS.values()):
        for lookup in (pwd.getpwuid,grp.getgrgid):
            try:lookup(uid)
            except KeyError:pass
            else:raise ValueError("fixture principal already assigned")
    net=Network();fx=None;passed=[]
    def ok(*names):
        for name in names:require(name in CASES and name not in passed,"case inventory");passed.append(name)
    try:
        net.setup()
        with tempfile.TemporaryDirectory(prefix="qe16-") as tmp:
            try:
                fx=Fixture(Path(tmp),commit,binary,net)
                for r in ( *x.NODES,"operator"):
                    require(fx.run(r,"preflight")==b"READY\n","role preflight")
                ok("five_distinct_network_namespaces","no_external_routes","six_capability_free_principals")
                fx.start("native",first=True);fx.run("floor","floor-init");fx.start("floor");fx.run("authority","init");fx.start("authority")
                fx.client("source","initial",1,1);require(fx.state()["version"]==2 and fx.admin("observe")==n.native_expected(fx.c,fx.state()),"initial native CAS")
                ok("front_mtls_native_cas_remote_floor")
                for r in ("source","destination"):
                    for dest,port in (("native",n.PORT),("floor",f15.PORT)):
                        # Actual TCP to live listeners, no route bypass or TLS credential needed.
                        p=net.cmd(*q14.command_for(x.UIDS[r],sys.executable,"-c",
                                  "import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex((sys.argv[1],int(sys.argv[2]))) else 1)",
                                  x.IPS[dest],port),role=r,check=False)
                        require(p.returncode==0,"direct route admitted");ok(r+"_direct_"+dest+"_denied")
                before=fx.state();native=fx.admin("observe");floor=fx.floor()
                for r,dest,case in (("source","authority","source_partition_no_write"),("authority","native","native_partition_no_write"),("authority","floor","floor_partition_no_write")):
                    with net.partition(r,dest):
                        fx.client("source",case,1,2,want="unavailable")
                        require(fx.state()==before and not (fx.root/"floor/pending.json").exists(),"partition changed authority")
                    require(fx.admin("observe")==native and fx.floor()==floor,"partition changed custody");ok(case)
                fx.stop("authority");fx.stop("native")
                fx.run("authority","probe",expected=3);ok("native_fails_closed_on_restart")
                fx.start("native");require(fx.admin("observe")==native,"native persistence");ok("native_restart_retains_commitment")
                fx.stop("floor");fx.run("authority","probe",expected=3);ok("floor_fails_closed_on_restart")
                fx.start("floor");require(fx.floor()==floor,"floor persistence");ok("floor_restart_retains_journal")
                fx.start("authority");fx.client("operator","drain",1,2,"drain");fx.client("operator","activate",2,2,"activate")
                fx.client("source","retired",3,2,"read","DENIED");ok("drain_activate_retire_source")
                fx.client("destination","destination",3,2);ok("destination_commits")
                fx.stop("authority");fx.start("authority",fault="after_native")
                fx.client("destination","pending",3,3,want="unavailable");fx.stop("authority",crash=True)
                fx.run("authority","probe",expected=3)
                pending=fx.pending();prior=fx.floor()
                fx.run("authority","reconcile","--pending-pin",b.sha(b"wrong"),"--floor-pin",a.digest(prior),expected=3)
                require(fx.pending()==pending,"wrong pin changed intent");ok("wrong_reconciliation_pin_denied")
                with net.partition("authority","floor"):
                    fx.run("authority","reconcile","--pending-pin",a.digest(pending),"--floor-pin",a.digest(prior),expected=3)
                    require(fx.pending()==pending,"partition removed pending")
                result=fx.run("authority","reconcile","--pending-pin",a.digest(pending),"--floor-pin",a.digest(prior))
                require(result["decision"]=="FORWARD_RECONCILED" and fx.state()["version"]==4,"exact forward recovery")
                ok("partition_after_native_pending_recovery")
                fx.start("authority");fx.client("destination","final",3,4,"read","READ")
                report=fx.run("authority","report");journal=fx.run("floor","floor-report");native=fx.admin("observe")
                ok("final_signed_floor_authority_agreement","signed_client_receipts_match_journal")
                for name,obj in (("config",fx.c),("native",fx.m),("floor-binding",fx.f),("network",fx.t),("authority-report",report),
                                 ("floor-report",journal),("native-observation",native),("recovery",result),("client-observations",fx.observations)):
                    write(out/(name+".json"),obj)
                for r in ("audit","floor-signing",*a.ROLES):shutil.copyfile(fx.pub/(r+".pem"),out/(r+".pem"))
                summary={"classification":"QE21C16_HOSTED_NETNS_QUALIFICATION_ONLY","candidate":commit,"network_pin":fx.pin,
                         "cases":sorted(passed),"owner_vm_acceptance":False,"independent_owner_attested":False,
                         "managed_application_cross_vm_accepted":False,"shared_supervisor":True,
                         "evidence":{p.name:b.sha(p.read_bytes()) for p in sorted(out.iterdir())},**b.AUTHORITY}
                require(set(passed)==set(CASES),"case completeness");write(out/"summary.json",summary)
                verify(commit,out,b.sha((out/"summary.json").read_bytes()))
            finally:
                if fx:fx.close()
    finally:net.close()


def verify(commit,out,pin):
    summary=a.read(out/"summary.json")
    require(b.sha(a.regular(out/"summary.json"))==pin and summary["candidate"]==commit
            and summary["classification"]=="QE21C16_HOSTED_NETNS_QUALIFICATION_ONLY"
            and summary["cases"]==sorted(CASES) and summary["owner_vm_acceptance"] is False
            and summary["independent_owner_attested"] is False and summary["managed_application_cross_vm_accepted"] is False
            and summary["shared_supervisor"] is True and all(summary[k]==v for k,v in b.AUTHORITY.items()),"qualification scope")
    names={"config.json","native.json","floor-binding.json","network.json","authority-report.json","floor-report.json",
           "native-observation.json","recovery.json","client-observations.json","audit.pem","floor-signing.pem",*[r+".pem" for r in a.ROLES]}
    require(set(summary["evidence"])==names,"evidence inventory")
    for name,v in summary["evidence"].items():require(b.sha(a.regular(out/name))==v,"evidence hash")
    c=a.read(out/"config.json");m=a.read(out/"native.json");f=a.read(out/"floor-binding.json");t=a.read(out/"network.json")
    x.bindings(c,m,f,t);require(c["commit"]==commit and t["scope"]==x.HOSTED and a.digest(t)==summary["network_pin"],"network binding")
    require(b.sha(a.regular(out/"audit.pem"))==c["audit_public_pin"] and b.sha(a.regular(out/"floor-signing.pem"))==f["signer_pin"],"report keys")
    r=o.verify_signed(out/"audit.pem",a.read(out/"authority-report.json"),("classification","network","state","native","floor",*b.AUTHORITY))
    j=o.verify_signed(out/"floor-signing.pem",a.read(out/"floor-report.json"),("classification","binding","state","floor",*b.AUTHORITY))
    s=f15.validate_managed_history(a.validate_state(c,r["state"]))
    require(r["classification"]=="QE21C16_CROSS_NODE_REPORT_ONLY" and r["network"]==t and j["classification"]=="QE21C15_FLOOR_JOURNAL_ONLY"
            and j["binding"]==f and j["state"]==s and r["floor"]==j["floor"]==f15.committed(c,m,f,s)
            and r["native"]==a.read(out/"native-observation.json")==n.native_expected(c,s)
            and all(r[k]==j[k]==v for k,v in b.AUTHORITY.items()),"journal and native disagreement")
    observations=a.read(out/"client-observations.json");events=[]
    for row in observations:
        role=row["role"];req=row["request"];receipt=row["receipt"];actual=receipt["outcome"]
        a.check_receipt(c,role,req,actual,receipt,out/(role+".pem"))
        if row["expected"]=="unavailable":
            require(actual==OFFLINE or actual=={"status":503,"response":{"error":"authority unavailable"}},"outage observation")
        else:
            require(actual["status"]==200 and actual["response"]["record"]["result"]==row["expected"],"client observation")
            events.append(actual["response"]["record"])
    # The one ambiguous pending write is durably reconciled, without a success response.
    require(len(s["events"])==len(events)+1 and s["events"][:-2]==events[:-1] and s["events"][-1]==events[-1]
            and s["events"][-2]["result"]=="COMMITTED" and s["events"][-2]["role"]=="destination"
            and s["phase"]=="DESTINATION_ACTIVE" and s["version"]==4,"reconciled journal inventory")
    recovery=a.read(out/"recovery.json")
    require(recovery["decision"]=="FORWARD_RECONCILED" and recovery["native"]==r["native"],"recovery evidence")
    return {"classification":summary["classification"],"candidate":commit,"verified_cases":len(CASES),"summary_pin":pin,**b.AUTHORITY}


def main():
    p=argparse.ArgumentParser();p.add_argument("command",choices=("qualify","verify","native-admin"))
    p.add_argument("--commit");p.add_argument("--binary",type=Path);p.add_argument("--folder",type=Path)
    p.add_argument("--summary-pin");p.add_argument("--root",type=Path);p.add_argument("--action",choices=("init","unseal","observe"))
    args=p.parse_args()
    if args.command=="native-admin":admin(args.root,args.action)
    elif args.command=="qualify":qualify(args.commit,args.binary,args.folder)
    else:print(b.encoded(verify(args.commit,args.folder,args.summary_pin)).decode(),end="")


if __name__=="__main__":main()
