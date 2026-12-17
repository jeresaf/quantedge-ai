"""Privileged disposable VM qualification harness, never production provisioning.

Two independent scopes: transient network-disabled systemd probes with numeric
UIDs, and an nftables matrix in a newly created loopback-only network namespace.
No persistent users, units, host firewall changes, credentials or application.
"""
import argparse
import grp
import json
import os
from pathlib import Path
import pwd
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import uuid

from deployment import phase21b_boundary as b

PORTS = dict(b.PORTS, orchestrator=21405, custodian=21406, auditor=21407,
             dashboard=21408, recovery=21409)
PATH_ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C"}
ATTEST="DISPOSABLE_VM_ONLY"
BASELINE="52060e05636ae18b7fd952a3fea43e3712803b36"

def require(ok,msg):
    b.require(ok,msg)

def preflight():
    tools={name:shutil.which(name,path=PATH_ENV["PATH"]) for name in
           ("systemd-run","systemctl","nft","setpriv","git")}
    collisions=[]
    for role,uid in b.ROLES.items():
        for lookup,kind in ((pwd.getpwuid,"uid"),(grp.getgrgid,"gid")):
            try: lookup(uid)
            except KeyError: continue
            collisions.append({"role":role,"numeric_id":uid,"kind":kind})
    pid1=Path("/proc/1/comm").read_text().strip()
    return {"classification":"PHASE21B_HOST_FIXTURE_PREFLIGHT_ONLY","effective_uid":os.geteuid(),
            "systemd_pid1":pid1=="systemd","tools":tools,"numeric_id_collisions":collisions,
            "ready":os.geteuid()==0 and pid1=="systemd" and all(tools.values()) and not collisions,
            "host_firewall_applied":False,"configuration_applied":False,**b.AUTHORITY}

def require_vm(attestation):
    require(attestation==ATTEST,"explicit disposable VM attestation required")
    p=preflight()
    require(p["ready"],"missing disposable VM prerequisites: "+b.canonical(p).decode())
    return p["tools"]

def nft_rules():
    # All nine listeners exist as negative-test targets. Only seven source UID
    # / destination-port pairs can originate connections. Established replies
    # only; no new IPv6, UDP or external traffic.
    ports=", ".join(str(v) for v in sorted(PORTS.values()))
    lines=["table inet qe21b_runtime {"," chain input {",
        "  type filter hook input priority 0; policy drop;",
        '  iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 ct state established accept',
        f'  iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {{ {ports} }} ct state new accept',
        " }"," chain output {","  type filter hook output priority 0; policy drop;",
        '  oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 ct state established accept']
    for a,c in b.EDGES:
        lines.append(f'  oifname "lo" meta skuid {b.ROLES[a]} ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {PORTS[c]} ct state new counter accept comment "grant-{a}-{c}"')
    lines+=['  counter drop comment "denied-new-or-other"'," }"," chain forward {",
            "  type filter hook forward priority 0; policy drop;"," }","}",""]
    return "\n".join(lines)

# Fixed off-line fixture code, not configurable commands or endpoints.
SERVER = """import os,socket,sys
uid,port,role=int(sys.argv[1]),int(sys.argv[2]),sys.argv[3]
assert os.getuid()==os.geteuid()==uid and os.getgid()==os.getegid()==uid
status=dict((x.split(':',1) for x in open('/proc/self/status') if ':' in x))
assert all(int(status[k],16)==0 for k in ('CapEff','CapPrm','CapInh','CapBnd','CapAmb'))
assert status['NoNewPrivs'].strip()=='1'
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
    s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(('127.0.0.1',port));s.listen(16)
    print('READY:'+role,flush=True)
    while True:
        c,_=s.accept()
        with c:
            c.settimeout(2)
            try:c.sendall(('QE21B:'+role+'\\n').encode())
            except OSError:pass
"""
CLIENT = """import json,os,socket,sys
uid=int(sys.argv[1]);roles=json.loads(sys.argv[2])
assert os.getuid()==os.geteuid()==uid and os.getgid()==os.getegid()==uid
status=dict((x.split(':',1) for x in open('/proc/self/status') if ':' in x))
assert all(int(status[k],16)==0 for k in ('CapEff','CapPrm','CapInh','CapBnd','CapAmb'))
assert status['NoNewPrivs'].strip()=='1'
rows=[]
for role,port in roles.items():
    s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(.8)
    try:
        try:s.connect(('127.0.0.1',port))
        except TimeoutError:
            rows.append({'target':role,'outcome':'CONNECT_TIMEOUT'});continue
        want=('QE21B:'+role+'\\n').encode();got=b''
        while len(got)<len(want):
            part=s.recv(len(want)-len(got))
            assert part
            got+=part
        assert got==want
        rows.append({'target':role,'outcome':'EXCHANGED'})
    finally:s.close()
print(json.dumps({'uid':uid,'rows':rows}),flush=True)
"""

def as_role(setpriv,role,program,args):
    uid=str(b.ROLES[role])
    return [setpriv,"--reuid="+uid,"--regid="+uid,"--clear-groups","--bounding-set=-all",
            "--inh-caps=-all","--ambient-caps=-all","--no-new-privs","/usr/bin/python3",
            "-I","-c",program,*args]

def run(args,**kwargs):
    return subprocess.run(args,check=True,capture_output=True,env=PATH_ENV,timeout=30,**kwargs)

def parse_counters(doc):
    found={}
    for entry in doc["nftables"]:
        row=entry.get("rule",{})
        if row.get("family")!="inet" or row.get("table")!="qe21b_runtime" or row.get("chain")!="output":
            continue
        label=row.get("comment")
        if not label: continue
        counters=[x["counter"]["packets"] for x in row["expr"] if "counter" in x]
        require(label not in found and len(counters)==1 and type(counters[0]) is int,"invalid packet counter")
        found[label]=counters[0]
    expected={"grant-"+a+"-"+c for a,c in b.EDGES}|{"denied-new-or-other"}
    require(set(found)==expected,"unexpected firewall rule counter inventory")
    require(all(found[k]>=1 for k in expected-{"denied-new-or-other"}),"missing allowed packet")
    require(found["denied-new-or-other"]>=65,"missing denied packet evidence")
    return found

def root_listener_check(role):
    with socket.create_connection(("127.0.0.1",PORTS[role]),timeout=2) as s:
        want=("QE21B:"+role+"\n").encode()
        got=b""
        while len(got)<len(want):
            part=s.recv(len(want)-len(got))
            require(bool(part),"fixture listener EOF")
            got+=part
        require(got==want,"fixture listener unavailable")

def firewall_inner(attestation):
    tools=require_vm(attestation)
    namespace=b.new_loopback_namespace()
    # No host nft operations preceding namespace creation. Require an empty
    # namespace and check syntax before applying its table.
    nft=tools["nft"]
    require(not run([nft,"list","tables"]).stdout.strip(),"namespace table inventory is not empty")
    servers={}
    try:
        for role,uid in b.ROLES.items():
            cmd=as_role(tools["setpriv"],role,SERVER,[str(uid),str(PORTS[role]),role])
            p=subprocess.Popen(cmd,env=PATH_ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            servers[role]=p
            require(bool(select.select([p.stdout],[],[],5)[0]),"listener startup timeout")
            require(p.stdout.readline().decode().strip()=="READY:"+role,"listener startup failed")
        for role in b.ROLES:root_listener_check(role)
        rules=nft_rules().encode()
        run([nft,"-c","-f","-"],input=rules)
        run([nft,"-f","-"],input=rules)
        matrix=[]
        for source,uid in b.ROLES.items():
            targets={r:PORTS[r] for r in b.ROLES if r!=source}
            r=json.loads(run(as_role(tools["setpriv"],source,CLIENT,[str(uid),b.canonical(targets).decode()])).stdout)
            require(r["uid"]==uid and len(r["rows"])==len(targets) and {x["target"] for x in r["rows"]}==set(targets),"client inventory")
            for x in r["rows"]:
                expected="EXCHANGED" if (source,x["target"]) in b.EDGES else "CONNECT_TIMEOUT"
                require(x["outcome"]==expected,"unexpected actual connection: "+source+" -> "+x["target"])
                matrix.append({"source":source,**x})
        require(all(p.poll() is None for p in servers.values()),"listener exited during matrix")
        counters=parse_counters(json.loads(run([nft,"-j","list","table","inet","qe21b_runtime"]).stdout))
        return {"namespace":namespace,"distinct_uid_count":len(set(b.ROLES.values())),
                "allowed":sum(x["outcome"]=="EXCHANGED" for x in matrix),
                "denied":sum(x["outcome"]=="CONNECT_TIMEOUT" for x in matrix),
                "matrix":matrix,"listeners_preverified":len(servers),"packet_counters":counters,
                "nftables_applied_in_disposable_namespace":True,"host_firewall_applied":False,
                "rules_sha256":b.sha(rules)}
    finally:
        for p in servers.values():
            if p.poll() is None:p.kill()
            p.communicate(timeout=5)
        # Namespace and table disappear with this inner process. No host flush.

def systemd_probes(attestation):
    tools=require_vm(attestation); reports={}
    with tempfile.TemporaryDirectory(prefix="qe21b-probe-",dir="/run") as td:
        root=Path(td);root.chmod(0o755)
        script=root/"phase21b_boundary.py"
        script.write_bytes(Path(b.__file__).read_bytes());script.chmod(0o644)
        for role,uid in b.ROLES.items():
            name="qe21b-fixture-"+uuid.uuid4().hex+"-"+role
            properties=[x for x in b.unit(role).splitlines() if "=" in x and x.split("=",1)[0] not in
                        {"Description","Type","User","Group","ExecStart"}]
            cmd=[tools["systemd-run"],"--quiet","--wait","--pipe","--collect","--unit="+name,
                 "--service-type=oneshot","--property=User="+str(uid),"--property=Group="+str(uid)]
            cmd.extend("--property="+x for x in properties)
            cmd.extend(["/usr/bin/python3","-I",str(script),"unit-probe",role])
            try:
                r=json.loads(run(cmd).stdout)
                require(r["role"]==role and r["effective_uid"]==uid and len(r["denials"])==8
                        and set(r["denials"].values())=={"EPERM"},"systemd runtime probe mismatch")
                require(all(r["capabilities"][k]==0 for k in ("effective","permitted","inheritable","ambient","bounding"))
                        and r["capabilities"]["no_new_privs"] is True,"systemd capability boundary mismatch")
                reports[role]=r
            finally:
                # Only the randomly named transient fixture unit, never a
                # persistent or pre-existing service. --collect removes it.
                subprocess.run([tools["systemctl"],"stop",name+".service"],env=PATH_ENV,
                               capture_output=True,timeout=10)
    return {"transient_units":len(reports),"distinct_uid_count":len({r["effective_uid"] for r in reports.values()}),
            "denial_probes":sum(len(r["denials"]) for r in reports.values()),"reports":reports,
            "persistent_units_created":False,"persistent_users_created":False}

def qualify(commit,attestation):
    b.candidate(commit); tools=require_vm(attestation)
    require(run([tools["git"],"rev-parse","HEAD"]).stdout.decode().strip()==commit,"checkout commit mismatch")
    require(not run([tools["git"],"status","--porcelain","--untracked-files=all"]).stdout.strip(),"clean detached checkout required")
    require(run([tools["git"],"rev-parse","--show-toplevel"]).stdout.decode().strip()==str(Path.cwd().resolve()),"run from checkout root")
    # Separate process must enter fresh network namespace. Never move the
    # supervisor or systemd control process out of their original namespace.
    r=subprocess.run([sys.executable,"-m","deployment.phase21b_host_fixture","firewall-inner",
        "--attest",attestation],check=True,capture_output=True,env=PATH_ENV,timeout=180)
    firewall=json.loads(r.stdout)
    systemd=systemd_probes(attestation)
    return b.seal({"classification":"PHASE21B_DISPOSABLE_VM_RUNTIME_FIXTURE_ONLY","candidate_commit":commit,
        "firewall":firewall,"systemd":systemd,"source_sha256":b.sha(Path(__file__).read_bytes()),
        "probe_source_sha256":b.sha(Path(b.__file__).read_bytes()),"mtls_tested":False,"application_deployed":False,
        "production_host_isolation":"NOT_ESTABLISHED",**b.AUTHORITY})

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest="action",required=True)
    s.add_parser("preflight")
    q=s.add_parser("qualify");q.add_argument("--commit",required=True);q.add_argument("--attest",required=True);q.add_argument("--output",type=Path,required=True)
    f=s.add_parser("firewall-inner");f.add_argument("--attest",required=True)
    a=p.parse_args()
    if a.action=="preflight":result=preflight()
    elif a.action=="firewall-inner":result=firewall_inner(a.attest)
    else:
        require(not a.output.exists(),"fresh output required")
        result=qualify(a.commit,a.attest);b.write_new(a.output,b.encoded(result))
    print(b.canonical(result).decode())

if __name__=="__main__":main()
