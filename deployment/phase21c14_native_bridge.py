"""C.14 fixture-only native OpenBao executor with exact forward reconciliation.

No remote endpoint, external provider secret or owner/production admission.
The C13 mTLS authority owns the only enrolled native client identity.
Native KV v2 CAS, local journal, external floor and durable pending intent
are jointly checked; neither silent rollback nor blind retries are allowed.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a

BASELINE="16a2a461445b0e970e5f1830ace8872e5d02aaff"
C13_REPORT_PIN="0b152aa48cf07fdf3b0b0499310d3d00fe055c075b9eba4fe8f7a1aef3240e90"
VERSION="2.7.3"
PORT=18424
MOUNT="qe-c14"
DATA="/"+MOUNT+"/data/resource"
AUTH="qe-c14-authority"
LOGIN="/auth/"+AUTH+"/login"
POLICY="qe14-bridge"
ROLE="qe14-bridge"
MAX_BYTES=1024*1024
FAULTS=("after_intent","after_native","after_state","after_floor")
UIDS={"bao":11230,"authority":11231,"source":11232,"destination":11233,"operator":11234}
SRC=(*a.SRC,"deployment/phase21b_renewal.py","deployment/phase21c14_native_bridge.py",
     "deployment/phase21c14_qualification.py","tests/test_phase21c14_native_bridge.py")
require=b.require

def source_receipt(commit):
    b.candidate(commit)
    root=Path(__file__).resolve().parents[1]
    return {"commit":commit,"files":{n:b.sha(a.regular(root/n)) for n in SRC}}

def binding(obj,c):
    a.exact(obj,("classification","config_pin","source_pin","candidate","c13_report_pin","binary_sha256","release",
                 "endpoint","mount","auth_mount","native_ca_pin","native_server_pin","native_bridge_pin"))
    require(obj["classification"]=="QE21C14_NATIVE_BINDING_V1" and c["scope"]=="LOOPBACK"
        and obj["config_pin"]==a.digest(c) and obj["candidate"]==c["commit"] and obj["c13_report_pin"]==C13_REPORT_PIN
        and obj["source_pin"]==a.digest(source_receipt(c["commit"])) and obj["release"]==VERSION
        and obj["endpoint"]=={"ip":"127.0.0.1","port":PORT} and obj["mount"]==MOUNT and obj["auth_mount"]==AUTH,"native binding scope")
    pins=[obj[k] for k in ("binary_sha256","native_ca_pin","native_server_pin","native_bridge_pin")]
    require(all(a.pin(x) for x in pins) and len(set(pins))==4,"native pin inventory")
    front={c["ca_pin"],c["authority"]["cert_pin"],*[v["cert_pin"] for v in c["clients"].values()]}
    require(not front.intersection(pins[1:]),"native/front trust must be separate")
    return obj

def native_expected(c,s):
    tx=a.ZERO
    for row in s["events"]:
        if row["request"]["action"]=="write" and row["result"]=="COMMITTED":tx=row["sha256"]
    return {"run":c["run"],"version":s["version"],"value_hash":s["value_hash"],"transaction":tx}

def floor_for(c,native_binding,s):
    return {**a.floor_for(c,s),"native_binding_pin":a.digest(native_binding),"native_commitment":native_expected(c,s)}

def reconstruct(c,events):
    s=a.initial(c)
    for row in events:
        s,want=a.advance(c,s,row["role"],row["request"])
        require(b.encoded(row)==b.encoded(want),"event replay mismatch")
    return s

def intent_for(c,m,s,n,row):
    return b.seal({"classification":"QE21C14_PENDING_INTENT_V1","binding_pin":a.digest(m),
                    "before":floor_for(c,m,s),"after":floor_for(c,m,n),"event":row})

def intent_states(c,m,s,p):
    """Authorize only the exact next deterministic event over a known floor."""
    a.exact(p,("classification","binding_pin","before","after","event","sha256"))
    a.validate_state(c,s)
    current=a.digest(s)
    if current==p["before"]["state_pin"]:old=s
    elif current==p["after"]["state_pin"]:
        require(bool(s["events"]),"pending after-state missing event")
        old=reconstruct(c,s["events"][:-1])
    else:raise ValueError("pending state not predecessor or successor")
    n,row=a.advance(c,old,p["event"]["role"],p["event"]["request"])
    require(b.encoded(p)==b.encoded(intent_for(c,m,old,n,row)),"pending intent mismatch")
    return old,n

def reconcile_decision(c,m,s,f,p,observed):
    old,n=intent_states(c,m,s,p);before,after=p["before"],p["after"]
    old_s,new_s=(a.digest(s)==before["state_pin"],a.digest(s)==after["state_pin"])
    old_f,new_f=(b.encoded(f)==b.encoded(before),b.encoded(f)==b.encoded(after))
    require((old_s and old_f) or (new_s and (old_f or new_f)),"impossible state/floor ordering")
    # If nothing reached native or journal, discard the uncommitted intent.
    if old_s and old_f and observed==before["native_commitment"]:return "ABORTED_UNCOMMITTED",old
    require(observed==after["native_commitment"],"native commitment not exact pending successor")
    return "FORWARD_RECONCILED",n

def parse_native(raw):
    require(len(raw)<=MAX_BYTES,"native response bound")
    def unique(pairs):
        d={}
        for k,v in pairs:
            require(k not in d,"duplicate native response key");d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=unique) if raw else {}

def transport(ctx,server_pin,method,path,token=None,body=None,source_ip="127.0.0.1"):
    # Only fixed loopback native port; no redirects, env address, or TLS fallback.
    require(path.startswith("/") and not path.startswith("//"),"native fixture route")
    conn=http.client.HTTPSConnection("127.0.0.1",PORT,context=ctx,timeout=4,source_address=(source_ip,0))
    try:
        conn.connect()
        require(b.sha(conn.sock.getpeercert(binary_form=True))==server_pin,"native server pin mismatch")
        headers={"Content-Type":"application/json"}
        if token is not None:headers["X-Vault-Token"]=token
        conn.request(method,"/v1"+path,None if body is None else b.canonical(body),headers)
        r=conn.getresponse();return r.status,parse_native(r.read(MAX_BYTES+1))
    except (http.client.HTTPException,UnicodeError,json.JSONDecodeError) as exc:
        raise ValueError("native transport unavailable") from exc
    finally:conn.close()

def client_context(ca,cert,key):
    ctx=ssl.create_default_context(cafile=str(ca));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert),str(key));return ctx

def observation(obj,run):
    d=obj["data"];v=d["data"];meta=d["metadata"]
    a.exact(v,("fixture","run","transaction"))
    require(v["run"]==run and type(v["fixture"]) is str and re.fullmatch(r"fabricated-[0-9a-f]{32}",v["fixture"]) is not None
            and (v["transaction"]==a.ZERO or a.pin(v["transaction"])),"native fixture envelope")
    require(type(meta["version"]) is int and 1<=meta["version"]<=a.MAX_EVENTS+1
            and meta["destroyed"] is False and meta["deletion_time"]=="","native version unavailable")
    return {"run":run,"version":meta["version"],"value_hash":b.sha(v["fixture"].encode()),"transaction":v["transaction"]}

class Native:
    def __init__(self,c,m,ca,cert,key):
        self.c=c;self.m=binding(m,c);self.token=None
        require(a.cert_pin(ca)==m["native_ca_pin"] and a.cert_pin(cert)==m["native_bridge_pin"],"native client material pin")
        a.regular(key,16384,True);self.ctx=client_context(ca,cert,key)
    def call(self,method,path,body=None,authenticated=True):
        return transport(self.ctx,self.m["native_server_pin"],method,path,self.token if authenticated else None,body)
    def login(self):
        status,obj=self.call("POST",LOGIN,{"name":ROLE},False)
        require(status==200,"native certificate auth refused")
        auth=obj["auth"];token=auth["client_token"]
        require(auth["policies"]==[POLICY] and auth.get("token_policies",auth["policies"])==[POLICY]
                and type(auth["lease_duration"]) is int and 0<auth["lease_duration"]<=600
                and type(token) is str and 1<len(token)<=1024 and all(33<=ord(ch)<=126 for ch in token),"native token scope")
        self.token=token
    def observe(self):
        require(self.token is not None,"native token absent")
        status,obj=self.call("GET",DATA)
        require(status==200,"native resource unavailable")
        return observation(obj,self.c["run"])
    def write(self,expected,req,successor):
        require(self.token is not None and b.sha(req["value"].encode())==successor["value_hash"],"native write binding")
        body={"options":{"cas":expected["version"]},"data":{"fixture":req["value"],"run":self.c["run"],"transaction":successor["transaction"]}}
        status,obj=self.call("POST",DATA,body)
        require(status==200 and obj["data"]["version"]==successor["version"],"native CAS not confirmed")
        require(self.observe()==successor,"native CAS readback mismatch")

class NativeAuthority(a.Authority):
    def __init__(self,c,m,state_dir,floor_dir,backend):
        super().__init__(c,state_dir,floor_dir);self.m=binding(m,c);self.backend=backend
        self.pending=self.floor_dir/"pending.json"
    def has_pending(self):return self.pending.exists() or self.pending.is_symlink()
    def clear_pending(self):
        a.regular(self.pending,private=True);self.pending.unlink()
        fd=os.open(self.floor_dir,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def local_state(self):
        return a.validate_state(self.c,a.read(self.state,True)),a.read(self.floor,True)
    def checked(self):
        require(not self.has_pending(),"pending intent requires explicit reconciliation")
        s,f=self.local_state()
        require(b.encoded(f)==b.encoded(floor_for(self.c,self.m,s)),"authority floor mismatch")
        require(self.backend.observe()==native_expected(self.c,s),"native commitment mismatch")
        return s
    def initialize(self):
        with self.locked():
            require(not any(x.exists() or x.is_symlink() for x in (self.state,self.floor,self.pending)),"fresh native authority files required")
            s=a.initial(self.c);require(self.backend.observe()==native_expected(self.c,s),"native genesis mismatch")
            a.atomic(self.state,s,True);a.atomic(self.floor,floor_for(self.c,self.m,s),True)
    def inject(self,point):
        if getattr(self,"fault",None)==point:
            require(self.c["scope"]=="LOOPBACK" and point in FAULTS,"fixture fault only")
            os._exit(97)
    def execute(self,role,peer_ip,peer_pin,req):
        require(role in a.ROLES and peer_ip==self.c["clients"][role]["ip"] and peer_pin==self.c["clients"][role]["cert_pin"],"peer identity mismatch")
        with self.locked():
            s=self.checked();n,row=a.advance(self.c,s,role,a.public_request(req));p=intent_for(self.c,self.m,s,n,row)
            a.atomic(self.pending,p,True);self.inject("after_intent")
            if row["result"]=="COMMITTED" and row["request"]["action"]=="write":
                self.backend.write(p["before"]["native_commitment"],req,p["after"]["native_commitment"])
            require(self.backend.observe()==p["after"]["native_commitment"],"prepublication native mismatch")
            self.inject("after_native")
            a.atomic(self.state,n);self.inject("after_state")
            a.atomic(self.floor,p["after"]);self.inject("after_floor")
            require(self.backend.observe()==p["after"]["native_commitment"],"postpublication native mismatch")
            self.clear_pending();require(self.checked()==n,"postpublication mismatch")
            return row
    def reconcile(self,pending_pin,floor_pin):
        with self.locked():
            p=a.read(self.pending,True);s,f=self.local_state()
            require(a.pin(pending_pin) and a.pin(floor_pin) and a.digest(p)==pending_pin and a.digest(f)==floor_pin,"external reconciliation pins")
            observed=self.backend.observe();decision,n=reconcile_decision(self.c,self.m,s,f,p,observed)
            if decision=="FORWARD_RECONCILED":
                if b.encoded(s)!=b.encoded(n):a.atomic(self.state,n)
                target=floor_for(self.c,self.m,n)
                if b.encoded(f)!=b.encoded(target):a.atomic(self.floor,target)
            require(self.backend.observe()==native_expected(self.c,n),"reconciliation native mismatch")
            self.clear_pending();require(self.checked()==n,"reconciliation postcheck")
            return {"decision":decision,"pending_pin":pending_pin,"prior_floor_pin":floor_pin,"result_floor_pin":a.digest(floor_for(self.c,self.m,n)),
                    "native":native_expected(self.c,n)}

def report_body(c,m,s):
    a.validate_state(c,s);binding(m,c)
    return {"classification":"PHASE21C14_NATIVE_AUTHORITY_REPORT_ONLY","config":c,"native_binding":m,"state":s,
            "floor":floor_for(c,m,s),"native":native_expected(c,s),"pending_absent":True,"actual_native_backend":True,
            "physical_host_independently_attested":False,"production_application_integrated":False,**b.AUTHORITY}

def signed_report(engine,sign_dir):
    sign_dir=a.private_dir(sign_dir);a.regular(sign_dir/"key.pem",16384,True)
    require(b.sha(a.regular(sign_dir/"public.pem",8192))==engine.c["audit_public_pin"],"audit public pin")
    s=engine.snapshot()
    return o.signed(sign_dir,report_body(engine.c,engine.m,s))

def verify_report(obj,pub,report_pin):
    require(a.pin(report_pin) and a.digest(obj)==report_pin,"external report pin")
    c=a.config(obj["config"]);m=binding(obj["native_binding"],c);s=a.validate_state(c,obj["state"])
    require(b.sha(a.regular(pub,8192))==c["audit_public_pin"],"audit key pin")
    expected=report_body(c,m,s);body=o.verify_signed(pub,obj,tuple(expected))
    require(b.encoded(body)==b.encoded(expected),"report exact scope")
    return body

def process_identity(uid):
    require(os.geteuid()==os.getuid()==os.getegid()==os.getgid()==uid and not os.getgroups(),"fixture UID boundary")
    fields={k:v.strip() for line in Path("/proc/self/status").read_text().splitlines() if ":" in line for k,v in [line.split(":",1)]}
    require(fields["NoNewPrivs"]=="1" and all(int(fields[k],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb")),"fixture capability boundary")
    require({n for _,n in socket.if_nameindex()}=={"lo"},"loopback-only fixture")

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("action",choices=("init","serve","report","reconcile","probe","client","direct","deny-files","least-privilege","native-cas-negative"))
    p.add_argument("--root",type=Path,required=True);p.add_argument("--role",choices=a.ROLES)
    p.add_argument("--fault",choices=FAULTS);p.add_argument("--pending-pin");p.add_argument("--floor-pin")
    args=p.parse_args();root=args.root
    try:
        c=a.config(a.read(root/"public/config.json"));m=binding(a.read(root/"public/native.json"),c)
        role=args.role if args.action in ("client","direct","deny-files") else "authority"
        require(role in UIDS,"fixture role");process_identity(UIDS[role])
        public=root/"public"
        if args.action=="deny-files":
            for path in (root/"bridge/key.pem",root/"state/state.json",root/"floor/floor.json",root/"native/key.pem"):
                try:
                    with open(path,"rb"):pass
                except PermissionError:continue
                raise ValueError("foreign custody accessible")
            print("DENIED",flush=True);return
        if args.action in ("client","direct"):
            key=root/role/"key.pem";cert=root/role/"leaf.pem"
            if args.action=="direct":
                ctx=client_context(public/"native-ca.pem",cert,key)
                try:transport(ctx,m["native_server_pin"],"GET",DATA,source_ip=c["clients"][role]["ip"])
                except (OSError,ValueError):print("DENIED",flush=True);return
                raise ValueError("foreign native TLS accepted")
            req=a.request_shape(a.strict(sys.stdin.buffer.read(4097)))
            try:out=a.request(c,role,public/"front-ca.pem",cert,key,req,timeout=12)
            except (OSError,http.client.HTTPException):out={"status":0,"response":{"error":"authority unavailable; no local fallback"}}
            print(b.encoded(a.client_receipt(c,role,req,out,cert,key)).decode(),end="",flush=True);return
        backend=Native(c,m,public/"native-ca.pem",root/"bridge/leaf.pem",root/"bridge/key.pem")
        backend.login()
        engine=NativeAuthority(c,m,root/"state",root/"floor",backend)
        if args.action=="init":engine.initialize()
        elif args.action=="serve":
            engine.fault=args.fault
            with a.listener(engine,public/"front-ca.pem",root/"authority/leaf.pem",root/"authority/key.pem") as s:
                print("READY",flush=True);s.serve_forever()
        elif args.action=="probe":print(b.encoded(engine.snapshot()).decode(),end="",flush=True)
        elif args.action=="reconcile":print(b.encoded(engine.reconcile(args.pending_pin,args.floor_pin)).decode(),end="",flush=True)
        elif args.action=="report":print(b.encoded(signed_report(engine,root/"signer")).decode(),end="",flush=True)
        elif args.action=="least-privilege":
            require(backend.call("GET","/sys/auth")[0]==403 and backend.call("GET","/"+MOUNT+"/data/other")[0]==403
                    and backend.call("DELETE",DATA)[0]==403,"native ACL broadened")
            print("DENIED",flush=True)
        elif args.action=="native-cas-negative":
            before=backend.observe()
            data={"fixture":"fabricated-"+"f"*32,"run":c["run"],"transaction":b.sha(b"invalid-cas")}
            require(backend.call("POST",DATA,{"data":data})[0]==400 and
                    backend.call("POST",DATA,{"options":{"cas":0},"data":data})[0]==400 and backend.observe()==before,
                    "native missing/stale CAS not rejected")
            print("DENIED",flush=True)
    except (OSError,ValueError,KeyError,TypeError,http.client.HTTPException) as exc:
        # No native response, token, request value, or stack dump.
        msg=str(exc)
        allowed=("native commitment mismatch","pending intent requires explicit reconciliation","external reconciliation pins",
                 "native commitment not exact pending successor","authority floor mismatch","pending intent mismatch")
        print("BLOCKED: "+(msg if msg in allowed else type(exc).__name__),file=sys.stderr,flush=True);sys.exit(3)

if __name__=="__main__":main()
