"""Fixed private cross-node authority transport. Fabricated fixture only.

Hosted namespaces and owner-operated VMs are explicitly different scopes.
The C.15 loopback entrypoints retain their scope; C.17 has a distinct policy.
"""
import argparse
import http.client
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c14_native_bridge as n
from deployment import phase21c15_floor as f15

BASELINE = "e677aeeff2a512e143d186d9638451246efab374"
C15_SUMMARY_PIN = "7fdd77748edbd8c357e53f086ac8e3f7051b83086bb53418415065e95c2b435d"
NODES = ("source", "destination", "authority", "native", "floor")
IPS = dict(zip(NODES, ("10.216.16.11", "10.216.16.12", "10.216.16.13", "10.216.16.14", "10.216.16.15")))
SUBNET = "10.216.16.0/24"
ATTEST = "DISPOSABLE_QE21C16_OWNER_VM_NO_PRODUCTION"
HOSTED = "HOSTED_NETNS"
OWNER = "OWNER_VM"
UIDS = {**n.UIDS, "native": n.UIDS["bao"], "floor": f15.UID}
SRC = (*f15.SRC, "deployment/phase21c16_network.py",
       "deployment/phase21c16_qualification.py", "tests/test_phase21c16_network.py",
       "deployment/phase21c17_application.py", "deployment/phase21c17_qualification.py",
       "tests/test_phase21c17_application.py",
       "deployment/phase21c18_recovery.py", "deployment/phase21c18_qualification.py",
       "deployment/phase21c18_owner.py", "tests/test_phase21c18_recovery.py")
require = b.require


def source_receipt(commit):
    b.candidate(commit)
    base = Path(__file__).resolve().parents[1]
    return {"commit": commit, "files": {p: b.sha(a.regular(base/p)) for p in SRC}}


def node(role):
    return "authority" if role == "operator" else role


def identity_pin(run, scope):
    if scope == OWNER:
        return a.host_pin(run)
    require(scope == HOSTED and a.nonce(run), "hosted scope")
    # This proves a run-specific namespace identifier, not a VM or owner.
    s = os.stat("/proc/self/ns/net")
    return b.sha(f"qe16-netns:{run}:{s.st_dev}:{s.st_ino}".encode())


def bindings(c, m, f, t):
    a.config(c)
    a.exact(t, ("classification", "scope", "candidate", "source_pin", "c15_summary_pin",
                "config_pin", "nodes", "native_binding_pin", "floor_binding_pin"))
    require(t["classification"] == "QE21C16_PRIVATE_NETWORK_BINDING_V1"
            and t["scope"] in (HOSTED, OWNER) and t["candidate"] == c["commit"]
            and t["source_pin"] == a.digest(source_receipt(c["commit"]))
            and t["c15_summary_pin"] == C15_SUMMARY_PIN and t["config_pin"] == a.digest(c)
            and c["scope"] == "OWNER_VM", "network scope")
    a.exact(t["nodes"], NODES)
    for role, v in t["nodes"].items():
        a.exact(v, ("ip", "host_pin"))
        require(v["ip"] == IPS[role] and a.pin(v["host_pin"]), "node inventory")
    require(len({v["host_pin"] for v in t["nodes"].values()}) == len(NODES), "node identity reuse")
    for r in ("authority", *a.ROLES):
        row = c["authority"] if r == "authority" else c["clients"][r]
        require(all(row[k] == t["nodes"][node(r)][k] for k in ("ip", "host_pin")), "front topology")
    a.exact(m, ("classification", "config_pin", "source_pin", "candidate", "c13_report_pin",
                "binary_sha256", "release", "endpoint", "mount", "auth_mount", "native_ca_pin",
                "native_server_pin", "native_bridge_pin"))
    require(m["classification"] == "QE21C16_NATIVE_NETWORK_BINDING_V1"
            and m["config_pin"] == a.digest(c) and m["candidate"] == c["commit"]
            and m["source_pin"] == t["source_pin"] and m["c13_report_pin"] == n.C13_REPORT_PIN
            and m["release"] == n.VERSION and m["endpoint"] == {"ip": IPS["native"], "port": n.PORT}
            and m["mount"] == n.MOUNT and m["auth_mount"] == n.AUTH, "native topology")
    a.exact(f, ("classification", "config_pin", "native_binding_pin", "source_pin", "c14_summary_pin",
                "endpoint", "ca_pin", "server_pin", "client_pin", "signer_pin"))
    require(f["classification"] == "QE21C16_REMOTE_FLOOR_BINDING_V1"
            and f["config_pin"] == a.digest(c) and f["native_binding_pin"] == a.digest(m)
            and f["source_pin"] == t["source_pin"] and f["c14_summary_pin"] == f15.C14_REPORT_PIN
            and f["endpoint"] == {"ip": IPS["floor"], "port": f15.PORT}, "floor topology")
    require(t["native_binding_pin"] == a.digest(m) and t["floor_binding_pin"] == a.digest(f), "binding pins")
    pins = [c["ca_pin"], c["audit_public_pin"], c["authority"]["cert_pin"],
            *[r["cert_pin"] for r in c["clients"].values()],
            *[m[k] for k in ("binary_sha256", "native_ca_pin", "native_server_pin", "native_bridge_pin")],
            *[f[k] for k in ("ca_pin", "server_pin", "client_pin", "signer_pin")]]
    require(all(a.pin(p) for p in pins) and len(set(pins)) == len(pins), "trust separation")
    return t


def materials(root, expected):
    pub = root/"public"
    c = a.read(pub/"config.json"); m = a.read(pub/"native.json")
    f = a.read(pub/"floor-binding.json"); t = a.read(pub/"network.json")
    bindings(c, m, f, t)
    require(a.pin(expected) and a.digest(t) == expected, "external network pin")
    return pub, c, m, f, t


def firewall_rules(role):
    """Reviewable IPv4 policy. Never applies changes to an owner host."""
    require(role in NODES,"unknown firewall node")
    rules=["*filter",":INPUT DROP [0:0]",":FORWARD DROP [0:0]",":OUTPUT DROP [0:0]",
           "-A INPUT -i lo -j ACCEPT","-A OUTPUT -o lo -j ACCEPT",
           "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
           "-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
    for source,dest,port in (("source","authority",a.PORT),("destination","authority",a.PORT),
                             ("authority","native",n.PORT),("authority","floor",f15.PORT)):
        match=f"-s {IPS[source]} -d {IPS[dest]} -p tcp --dport {port} -j ACCEPT"
        if role==source:rules.append("-A OUTPUT "+match)
        if role==dest:rules.append("-A INPUT "+match)
    return "\n".join([*rules,"COMMIT",""])


def owner_bind(pub,inventory,commit,run):
    """Create a public binding from separately generated owner identities.

    No key generation, secret distribution or VM attestation is implied.
    All input certificates are public. The caller distributes the digest by
    independent channel before any service starts.
    """
    a.exact(inventory,("host_pins","binary_sha256"));a.exact(inventory["host_pins"],NODES)
    require(a.nonce(run) and a.pin(inventory["binary_sha256"]),"owner inventory")
    hosts=inventory["host_pins"]
    def cert(name):return a.cert_pin(pub/(name+".pem"))
    def signer(name):return b.sha(a.regular(pub/(name+".pem"),8192))
    nodes={r:{"ip":IPS[r],"host_pin":hosts[r]} for r in NODES}
    c=a.config({"scope":"OWNER_VM","commit":commit,"source_pin":a.digest(a.source_receipt(commit)),
                "run":run,"c12_report_pin":a.C12_REPORT_PIN,"ca_pin":cert("front-ca"),"audit_public_pin":signer("audit"),
                "authority":{**nodes["authority"],"port":a.PORT,"cert_pin":cert("authority")},
                "clients":{r:{**nodes[node(r)],"cert_pin":cert(r)} for r in a.ROLES}})
    pin=a.digest(source_receipt(commit))
    m={"classification":"QE21C16_NATIVE_NETWORK_BINDING_V1","config_pin":a.digest(c),"source_pin":pin,
       "candidate":commit,"c13_report_pin":n.C13_REPORT_PIN,"binary_sha256":inventory["binary_sha256"],"release":n.VERSION,
       "endpoint":{"ip":IPS["native"],"port":n.PORT},"mount":n.MOUNT,"auth_mount":n.AUTH,
       "native_ca_pin":cert("native-ca"),"native_server_pin":cert("native-server"),"native_bridge_pin":cert("native-bridge")}
    f={"classification":"QE21C16_REMOTE_FLOOR_BINDING_V1","config_pin":a.digest(c),"native_binding_pin":a.digest(m),
       "source_pin":pin,"c14_summary_pin":f15.C14_REPORT_PIN,"endpoint":{"ip":IPS["floor"],"port":f15.PORT},
       "ca_pin":cert("floor-ca"),"server_pin":cert("floor-server"),"client_pin":cert("floor-client"),
       "signer_pin":signer("floor-signing")}
    t={"classification":"QE21C16_PRIVATE_NETWORK_BINDING_V1","scope":OWNER,"candidate":commit,"source_pin":pin,
       "c15_summary_pin":C15_SUMMARY_PIN,"config_pin":a.digest(c),"nodes":nodes,
       "native_binding_pin":a.digest(m),"floor_binding_pin":a.digest(f)}
    bindings(c,m,f,t)
    files=[(pub/(name+".json"),obj) for name,obj in (("config",c),("native",m),("floor-binding",f),("network",t))]
    require(not any(p.exists() or p.is_symlink() for p,_ in files),"refuse binding overwrite")
    for path,obj in files:
        with path.open("xb") as stream:stream.write(b.encoded(obj))
        path.chmod(0o444)
    return a.digest(t)


def preflight(c, t, role, attest=None):
    r = node(role)
    require(r in NODES and identity_pin(c["run"], t["scope"]) == t["nodes"][r]["host_pin"], "wrong execution node")
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == UIDS[role]
            and not os.getgroups(), "principal boundary")
    fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    require(fields["NoNewPrivs"].strip() == "1" and all(int(fields[k], 16) == 0 for k in
            ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")), "capability boundary")
    # Exact connected subnet only; no routes to another network or default gateway.
    routes = [line.split() for line in Path("/proc/net/route").read_text().splitlines()[1:] if line.split()]
    expected_dest = int.from_bytes(ipaddress.IPv4Address("10.216.16.0").packed, "little")
    expected_mask = int.from_bytes(ipaddress.IPv4Address("255.255.255.0").packed, "little")
    require(len(routes) == 1 and int(routes[0][1], 16) == expected_dest
            and int(routes[0][7], 16) == expected_mask and int(routes[0][2], 16) == 0, "isolated route inventory")
    require(not any(row.split()[-1] != "lo" and row.split()[0] != "fe800000000000000000000000000000"
                    and int(row.split()[-2], 16) & 1
                    for row in Path("/proc/net/ipv6_route").read_text().splitlines()), "IPv6 routed traffic forbidden")
    with socket.socket() as s:
        s.bind((IPS[r], 0))
    require(len(socket.if_nameindex()) == 2, "single private interface required")
    import json
    addr = subprocess.run(["ip","-j","-4","address","show"],capture_output=True,check=True,timeout=10)
    interfaces=json.loads(addr.stdout)
    active=[(row["ifname"],v["local"],v["prefixlen"]) for row in interfaces for v in row["addr_info"] if row["ifname"]!="lo"]
    require(len(active)==1 and active[0][1:]==(IPS[r],24),"exact interface address")
    if t["scope"] == OWNER:
        require(attest == ATTEST, "owner isolation attestation required")
        def cmd(*args):
            if args[0]=="git":args=("git","-c","safe.directory="+str(Path(__file__).resolve().parents[1]),*args[1:])
            return subprocess.run(args, capture_output=True, timeout=15, cwd=Path(__file__).resolve().parents[1],
                                  env={"PATH":"/usr/bin:/bin", "LANG":"C", "HOME":"/tmp"})
        vm = cmd("systemd-detect-virt", "--vm"); cont = cmd("systemd-detect-virt", "--container")
        require(vm.returncode == 0 and cont.returncode == 1 and cont.stdout.strip() == b"none"
                and Path("/proc/1/comm").read_text().strip() == "systemd", "actual non-container systemd VM required")
        require(cmd("git", "rev-parse", "HEAD").stdout.decode().strip() == c["commit"]
                and cmd("git", "symbolic-ref", "-q", "HEAD").returncode == 1
                and cmd("git", "status", "--porcelain", "--untracked-files=no").stdout == b"", "detached clean checkout")
        for path in SRC:
            v = cmd("git", "show", "HEAD:"+path)
            require(v.returncode == 0 and v.stdout == a.regular(Path(__file__).resolve().parents[1]/path), "checkout bytes")
    else:
        require(attest is None, "hosted scope does not take owner attestation")


def transport(ctx, pin, endpoint, source, method, path, token=None, body=None):
    require(endpoint in ({"ip": IPS["native"], "port": n.PORT},) and source in (IPS["authority"], IPS["native"])
            and path.startswith("/") and not path.startswith("//"), "fixed native transport")
    conn = http.client.HTTPSConnection(endpoint["ip"], endpoint["port"], context=ctx, timeout=4, source_address=(source,0))
    try:
        conn.connect(); require(b.sha(conn.sock.getpeercert(binary_form=True)) == pin, "native server pin")
        headers = {"Content-Type":"application/json"}
        if token is not None: headers["X-Vault-Token"] = token
        conn.request(method, "/v1"+path, None if body is None else b.canonical(body), headers)
        response = conn.getresponse()
        return response.status, n.parse_native(response.read(n.MAX_BYTES+1))
    except (http.client.HTTPException, UnicodeError) as exc:
        raise ValueError("native transport unavailable") from exc
    finally: conn.close()


class Native(n.Native):
    def __init__(self, c, m, f, t, ca, cert, key):
        bindings(c,m,f,t); self.c=c; self.m=m; self.token=None
        require(a.cert_pin(ca)==m["native_ca_pin"] and a.cert_pin(cert)==m["native_bridge_pin"], "native material pin")
        a.regular(key,16384,True); self.ctx=n.client_context(ca,cert,key)
    def call(self, method, path, body=None, authenticated=True):
        require((method,path) in (("POST",n.LOGIN),("GET",n.DATA),("POST",n.DATA)), "bridge route prohibited")
        return transport(self.ctx,self.m["native_server_pin"],self.m["endpoint"],IPS["authority"],
                         method,path,self.token if authenticated else None,body)


class FloorStore(f15.FloorStore):
    def __init__(self,c,m,f,t,root,signer):
        bindings(c,m,f,t); self.c=c; self.m=m; self.f=f
        self.root=a.private_dir(root); self.signer=a.private_dir(signer)
        require(b.sha(a.regular(self.signer/"public.pem",8192))==f["signer_pin"],"floor signer pin")
        a.regular(self.signer/"key.pem",16384,True); self.state=self.root/"state.json"


class FloorHandler(a.Handler):
    def do_POST(self):
        store=self.server.store
        if self.client_address[0]!=IPS["authority"] or b.sha(self.connection.getpeercert(binary_form=True))!=store.f["client_pin"]:
            return self.answer(403,{"error":"denied"})
        try:
            lengths=self.headers.get_all("Content-Length",[])
            require(len(lengths)==1 and lengths[0].isascii() and lengths[0].isdigit() and 0<int(lengths[0])<=8192
                    and not self.headers.get_all("Transfer-Encoding") and self.headers.get("Content-Type")=="application/json","floor body")
            body=a.strict(self.rfile.read(int(lengths[0])))
            if self.path=="/v1/read":
                a.exact(body,()); row=store.read()
            elif self.path=="/v1/publish":
                a.exact(body,("expected","event")); row=store.publish(body["expected"],body["event"])
            else: return self.answer(404,{"error":"denied"})
            return self.answer(200,row)
        except (ValueError,KeyError,TypeError,OSError): return self.answer(409,{"error":"floor refused"})


def floor_listener(store,ca,cert,key):
    require(a.cert_pin(ca)==store.f["ca_pin"] and a.cert_pin(cert)==store.f["server_pin"],"floor TLS pins")
    a.regular(key,16384,True); store.read()
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.verify_mode=ssl.CERT_REQUIRED; ctx.load_verify_locations(cafile=str(ca))
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3; ctx.load_cert_chain(str(cert),str(key))
    s=a.Server((IPS["floor"],f15.PORT),FloorHandler); s.store=store; s.tls=ctx; return s


class FloorClient(f15.FloorClient):
    def __init__(self,c,m,f,t,ca,cert,key,pub):
        bindings(c,m,f,t); self.c=c; self.m=m; self.f=f; self.pub=pub
        require(a.cert_pin(ca)==f["ca_pin"] and a.cert_pin(cert)==f["client_pin"],"floor client TLS pins")
        a.regular(key,16384,True); self.ctx=n.client_context(ca,cert,key)
    def call(self,path,body):
        require(path in ("/v1/read","/v1/publish"),"floor route")
        conn=http.client.HTTPSConnection(IPS["floor"],f15.PORT,context=self.ctx,timeout=4,source_address=(IPS["authority"],0))
        try:
            conn.connect(); require(b.sha(conn.sock.getpeercert(binary_form=True))==self.f["server_pin"],"floor server pin")
            conn.request("POST",path,b.encoded(body),{"Content-Type":"application/json"})
            response=conn.getresponse(); raw=response.read(a.MAX_BYTES+1); require(response.status==200,"floor refused")
            return f15.verify_receipt(self.c,self.m,self.f,self.pub,a.strict(raw))
        except http.client.HTTPException as exc: raise ValueError("floor unavailable") from exc
        finally: conn.close()


class Authority(f15.Authority):
    def __init__(self,c,m,f,t,state_dir,intent_dir,backend,remote):
        bindings(c,m,f,t); a.Authority.__init__(self,c,state_dir,intent_dir)
        self.m=m; self.f=f; self.t=t; self.backend=backend; self.remote=remote
        self.pending=self.floor_dir/"pending.json"
    def inject(self,point):
        if getattr(self,"fault",None)==point:
            require(self.t["scope"]==HOSTED and point in n.FAULTS,"hosted fault only")
            os._exit(97)


def report(engine,signer):
    s=engine.snapshot()
    require(b.sha(a.regular(signer/"public.pem",8192))==engine.c["audit_public_pin"],"audit signer pin")
    return o.signed(signer,{"classification":"QE21C16_CROSS_NODE_REPORT_ONLY","network":engine.t,
                            "state":s,"native":n.native_expected(engine.c,s),
                            "floor":f15.committed(engine.c,engine.m,engine.f,s),**b.AUTHORITY})


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("identity","firewall","owner-bind","preflight","floor-init","floor-serve","floor-report","init","serve","probe","report","reconcile","client"))
    p.add_argument("--root",type=Path); p.add_argument("--pin"); p.add_argument("--role",choices=(*a.ROLES,"authority","native","floor"))
    p.add_argument("--scope",choices=(HOSTED,OWNER)); p.add_argument("--run"); p.add_argument("--commit"); p.add_argument("--inventory",type=Path)
    p.add_argument("--attest"); p.add_argument("--fault",choices=n.FAULTS); p.add_argument("--pending-pin"); p.add_argument("--floor-pin")
    args=p.parse_args()
    try:
        if args.action=="identity":
            print(identity_pin(args.run,args.scope)); return
        if args.action=="firewall":print(firewall_rules(args.role),end=""); return
        if args.action=="owner-bind":print(owner_bind(args.root/"public",a.read(args.inventory),args.commit,args.run)); return
        root=args.root; pub,c,m,f,t=materials(root,args.pin)
        role=args.role if args.action in ("client","preflight") else "floor" if args.action.startswith("floor-") else "authority"
        if args.action=="client": require(role in a.ROLES,"client role")
        preflight(c,t,role,args.attest)
        require(args.fault is None or (args.action=="serve" and t["scope"]==HOSTED),"fault scope")
        if args.action=="preflight": print("READY"); return
        if role=="floor":
            store=FloorStore(c,m,f,t,root/"custody",root/"floor-signer")
            if args.action=="floor-init": store.initialize()
            elif args.action=="floor-report": print(b.encoded(store.report()).decode(),end="")
            else:
                with floor_listener(store,pub/"floor-ca.pem",root/"floor-server/leaf.pem",root/"floor-server/key.pem") as s:
                    print("READY",flush=True); s.serve_forever()
            return
        if args.action=="client":
            cert=root/role/"leaf.pem"; key=root/role/"key.pem"; req=a.request_shape(a.strict(sys.stdin.buffer.read(4097)))
            try: out=a.request(c,role,pub/"front-ca.pem",cert,key,req,timeout=15)
            except (OSError,http.client.HTTPException): out={"status":0,"response":{"error":"authority unavailable; no local fallback"}}
            print(b.encoded(a.client_receipt(c,role,req,out,cert,key)).decode(),end=""); return
        remote=FloorClient(c,m,f,t,pub/"floor-ca.pem",root/"floor-client/leaf.pem",root/"floor-client/key.pem",pub/"floor-signing.pem")
        backend=Native(c,m,f,t,pub/"native-ca.pem",root/"bridge/leaf.pem",root/"bridge/key.pem"); backend.login()
        engine=Authority(c,m,f,t,root/"state",root/"floor",backend,remote)
        if args.action=="init": engine.initialize()
        elif args.action=="serve":
            engine.fault=args.fault
            with a.listener(engine,pub/"front-ca.pem",root/"authority/leaf.pem",root/"authority/key.pem") as s:
                print("READY",flush=True); s.serve_forever()
        elif args.action=="probe": print(b.encoded(engine.snapshot()).decode(),end="")
        elif args.action=="report": print(b.encoded(report(engine,root/"signer")).decode(),end="")
        elif args.action=="reconcile": print(b.encoded(engine.reconcile(args.pending_pin,args.floor_pin)).decode(),end="")
    except (ValueError,KeyError,TypeError,OSError,http.client.HTTPException,subprocess.SubprocessError) as exc:
        print("BLOCKED: "+type(exc).__name__,file=sys.stderr); sys.exit(3)


if __name__=="__main__":
    main()
