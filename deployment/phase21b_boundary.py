"""Phase 21B.2/3: non-applying Linux service proposal and isolated socket-capability fixture.

No production endpoint, secret, systemd installation, firewall application or
provider connection. The live fixture uses only ephemeral loopback TCP pairs.
"""
import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys

ROLES = dict(zip(("orchestrator", "gateway", "custodian", "auditor", "ledger",
                  "dashboard", "recovery", "broker", "openbao"),
                 (11001,11002,11003,11004,11005,11006,11007,11009,11010)))
EDGES = (("orchestrator","gateway"), ("gateway","ledger"), ("dashboard","ledger"),
         ("gateway","broker"), ("custodian","broker"), ("auditor","broker"),
         ("broker","openbao"))
PORTS = {"gateway":21401,"ledger":21402,"broker":21403,"openbao":21404}
BASELINE = "9c732032a0bf21da95e45b2df163842e36a8253a"
AUTHORITY = dict(production_admission=False, research_admission=False, release_authorized=False,
                 holdout_accessed=False, holdout_release_authorized=False, actual_api_spend=0,
                 actual_provider_credential_loaded=False, provider_connected=False, model_calls=0,
                 economic_evaluations=0, new_attempts_authorized=0, real_data_acquired=False,
                 real_orders=0, promotion="BLOCKED", independent_D7="BLOCKED",
                 independent_D8="BLOCKED", independent_D9="BLOCKED")
LIMIT = 256 * 1024

def require(condition, message):
    if not condition:
        raise ValueError(message)

def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",",":"), ensure_ascii=False, allow_nan=False).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def seal(data):
    return dict(data,sha256=sha(canonical(data)))

def encoded(data):
    return canonical(data)+b"\n"

def candidate(commit):
    require(type(commit) is str and re.fullmatch(r"[0-9a-f]{40}",commit) is not None,"invalid commit")

def unit(role):
    require(role in ROLES,"unknown role")
    # Deliberately non-networked probe units, not application services.
    return f"""[Unit]
Description=QuantEdge disposable boundary probe ({role})

[Service]
Type=oneshot
User=qe21-{role}
Group=qe21-{role}
ExecStart=/usr/bin/python3 -I /opt/quantedge-fixture/phase21b_boundary.py unit-probe {role}
TimeoutStartSec=20s
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateNetwork=yes
IPAddressDeny=any
SocketBindDeny=any
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=~@network-io
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
MemoryDenyWriteExecute=yes
TasksMax=8
MemoryMax=128M
"""

def nft_proposal():
    # For a dedicated, initially empty fixture namespace ONLY. Never installed here.
    # No global flush or host rules; default deny all new traffic except declared flows.
    lines=["# PROPOSAL ONLY: dedicated disposable namespace; never host-wide.",
           "table inet qe21b_fixture {",
           "  chain input {",
           "    type filter hook input priority 0; policy drop;",
           '    iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 ct state established accept',
           '    iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport { 21401, 21402, 21403, 21404 } ct state new accept',
           "  }",
           "  chain output {",
           "    type filter hook output priority 0; policy drop;",
           '    oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 ct state established accept']
    for source, target in EDGES:
        lines.append(f'    oifname "lo" meta skuid {ROLES[source]} ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {PORTS[target]} ct state new accept')
    lines += ["  }","  chain forward {","    type filter hook forward priority 0; policy drop;","  }","}",""]
    return "\n".join(lines)

def documents(commit):
    candidate(commit)
    matrix=[{"source":a,"target":b,"proposed": "ALLOW" if (a,b) in EDGES else "DENY"}
            for a in ROLES for b in ROLES if a!=b]
    plan=seal({"classification":"PHASE21B_DISPOSABLE_BOUNDARY_PROPOSAL_ONLY", "candidate_commit":commit,
        "qualified_source_baseline":BASELINE, "roles":{r:{"proposed_uid":u,"host":None,
        "credential_reference":None,"external_egress":"DENY","unit_applied":False} for r,u in ROLES.items()},
        "flow_matrix":matrix,"proposed_internal_tcp_ports":PORTS,"network_policy_applied":False,
        "probe_units_network_disabled":True,"application_units_configured":False,
        "system_users_created":False,"system_services_installed":False,"provider_endpoint":None,
        "owner_topology_confirmed":False,"apply_supported":False,**AUTHORITY})
    files={f"qe21-{r}.service":unit(r).encode() for r in ROLES}
    files["qe21-fixture.sysusers.conf"]="".join(f'u qe21-{r} {u} "QuantEdge disposable {r}" - /usr/sbin/nologin\n'
                                                  for r,u in ROLES.items()).encode()
    files["network-policy.proposed.nft"]=nft_proposal().encode()
    files["boundary-plan.json"]=encoded(plan)
    return files

def expected_manifest(files):
    return "".join(f"{sha(raw)}  {name}\n" for name,raw in sorted(files.items())).encode()

def write_new(path, raw):
    with Path(path).open("xb") as f:
        f.write(raw)

def prepare(root,commit):
    root=Path(root)
    files=documents(commit)
    root.mkdir(mode=0o700)
    for name,raw in files.items():
        write_new(root/name,raw)
    manifest=expected_manifest(files)
    write_new(root/"SHA256SUMS",manifest)
    return verify(root,commit,sha(manifest))

def verify(root,commit,pin):
    root=Path(root); files=documents(commit)
    require(root.is_dir() and not root.is_symlink(),"regular proposal directory required")
    expected=dict(files,SHA256SUMS=expected_manifest(files))
    require(type(pin) is str and pin==sha(expected["SHA256SUMS"]),"manifest pin mismatch")
    require({p.name for p in root.iterdir()}==set(expected),"unexpected proposal inventory")
    for name,raw in expected.items():
        p=root/name
        require(p.is_file() and not p.is_symlink() and p.stat().st_size==len(raw)<=LIMIT,"unsafe proposal file")
        require(p.read_bytes()==raw,"proposal bytes differ: "+name)
    return seal({"classification":"PHASE21B_DISPOSABLE_BOUNDARY_PROPOSAL_VERIFIED_ONLY",
                 "candidate_commit":commit,"manifest_sha256":pin,"verified_files":len(files),
                 "proposed_flows":len(EDGES),"proposed_denials":len(ROLES)*(len(ROLES)-1)-len(EDGES),
                 "configuration_applied":False,**AUTHORITY})

# Linux seccomp capability fixture: default EPERM, no new descriptors, sockets,
# filesystem opens, process creation, exec, ptrace, networking or fd passing.
# Only already-open dedicated connection FDs and stdout/stderr are used.
ALLOWED_SYSCALLS = ("read","write","close","exit","exit_group","rt_sigreturn",
                    "rt_sigaction","rt_sigprocmask","brk","mmap","mprotect","munmap",
                    "mremap","futex","clock_gettime","getpid","gettid","getuid",
                    "geteuid","getgid","getegid","getrandom","sched_yield","madvise",
                    "fstat","newfstatat","lseek")
def process_status():
    return dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)

def drop_capabilities(libc):
    # Namespace-root is not host root. Drop all available bounding, permitted,
    # effective and inheritable capabilities before loading the worker filter.
    current=process_status()
    bounding=int(current["CapBnd"],16)
    if int(current["CapEff"],16) & (1<<8):  # CAP_SETPCAP
        for cap in range(bounding.bit_length()):
            if bounding & (1<<cap):
                require(libc.prctl(24,cap,0,0,0)==0,"capability bounding drop failed")
    class Header(ctypes.Structure):
        _fields_=[("version",ctypes.c_uint32),("pid",ctypes.c_int)]
    class Data(ctypes.Structure):
        _fields_=[("effective",ctypes.c_uint32),("permitted",ctypes.c_uint32),("inheritable",ctypes.c_uint32)]
    libc.capset.argtypes=[ctypes.POINTER(Header),ctypes.POINTER(Data)]
    libc.capset.restype=ctypes.c_int
    header=Header(0x20080522,0); data=(Data*2)()
    require(libc.capset(ctypes.byref(header),data)==0,"capset denied")
    status=process_status()
    require(all(int(status[k],16)==0 for k in ("CapEff","CapPrm","CapInh","CapAmb")),"worker capabilities remain")
    require(status["NoNewPrivs"].strip()=="1","no_new_privs not set")
    return {"effective":0,"permitted":0,"inheritable":0,"ambient":0,
            "bounding":int(status["CapBnd"],16),"no_new_privs":True}

def lock_syscalls():
    require(sys.platform=="linux","Linux seccomp required")
    require(len(list(Path("/proc/self/task").iterdir()))==1,"single-thread worker required")
    libc=ctypes.CDLL(None,use_errno=True)
    libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
    libc.prctl.restype=ctypes.c_int
    require(libc.prctl(38,1,0,0,0)==0,"no_new_privs denied")
    capabilities=drop_capabilities(libc)
    sec=ctypes.CDLL("libseccomp.so.2",use_errno=True)
    sec.seccomp_init.argtypes=[ctypes.c_uint32]; sec.seccomp_init.restype=ctypes.c_void_p
    sec.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p]; sec.seccomp_syscall_resolve_name.restype=ctypes.c_int
    sec.seccomp_rule_add.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint]; sec.seccomp_rule_add.restype=ctypes.c_int
    sec.seccomp_load.argtypes=[ctypes.c_void_p]; sec.seccomp_load.restype=ctypes.c_int
    sec.seccomp_release.argtypes=[ctypes.c_void_p]; sec.seccomp_release.restype=None
    ctx=sec.seccomp_init(0x00050000|errno.EPERM)
    require(bool(ctx),"seccomp allocation failed")
    try:
        for name in ALLOWED_SYSCALLS:
            nr=sec.seccomp_syscall_resolve_name(name.encode())
            require(nr>=0 and sec.seccomp_rule_add(ctx,0x7fff0000,nr,0)==0,"seccomp rule failed: "+name)
        require(sec.seccomp_load(ctx)==0,"seccomp load failed")
    finally:
        sec.seccomp_release(ctx)
    return capabilities

def denied(fn):
    try:
        value=fn()
    except OSError as ex:
        require(ex.errno==errno.EPERM,"unexpected denial "+str(ex.errno))
        return "EPERM"
    if isinstance(value,socket.socket): value.close()
    raise ValueError("prohibited syscall succeeded")

def exact_read(fd,size):
    parts=[]
    while size:
        data=os.read(fd,size)
        require(bool(data),"unexpected connection EOF")
        size-=len(data); parts.append(data)
    return b"".join(parts)

def exact_write(fd,data):
    while data:
        n=os.write(fd,data)
        require(n>0,"short write")
        data=data[n:]

def message(source,target):
    return ("QE21B-FIXTURE:"+source+":"+target+"\n").encode()

def neighbors(role):
    return {b if a==role else a for a,b in EDGES if role in (a,b)}

def check_descriptor_inventory(expected):
    # /proc enumeration itself temporarily opens a descriptor. Ignore it only
    # if it no longer exists; all other inherited descriptors must be declared.
    observed=set()
    for name in os.listdir("/proc/self/fd"):
        fd=int(name)
        try: os.fstat(fd)
        except OSError as ex:
            if ex.errno==errno.EBADF: continue
            raise
        observed.add(fd)
    require(observed==set(expected)|{0,1,2},"unexpected inherited FD inventory")

def worker(role, mapping, unit_only=False):
    require(role in ROLES and isinstance(mapping,dict),"invalid worker")
    require(set(mapping)==(set() if unit_only else neighbors(role)),"unexpected role edge set")
    require(all(type(fd) is int and fd>2 for fd in mapping.values()) and len(set(mapping.values()))==len(mapping),"invalid descriptors")
    check_descriptor_inventory(mapping.values())
    for fd in mapping.values():
        require(stat.S_ISSOCK(os.fstat(fd).st_mode),"not a socket")
    # Only network test workers create unconnected probes; no traffic is sent.
    tcp=udp=None
    try:
        if not unit_only:
            tcp=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        capabilities=lock_syscalls()
        probes={
            "new_ipv4_tcp":denied(lambda:socket.socket(socket.AF_INET,socket.SOCK_STREAM)),
            "new_ipv6_tcp":denied(lambda:socket.socket(socket.AF_INET6,socket.SOCK_STREAM)),
            "new_ipv4_udp":denied(lambda:socket.socket(socket.AF_INET,socket.SOCK_DGRAM)),
            "new_unix":denied(lambda:socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)),
            "new_raw":denied(lambda:socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW)),
            "socketpair":denied(lambda:socket.socketpair()),
            "filesystem_open":denied(lambda:os.open("/dev/null",os.O_RDONLY)),
            "descriptor_dup":denied(lambda:os.dup(1)),
        }
        if not unit_only:
            probes.update({
                "direct_tcp_connect":denied(lambda:tcp.connect(("127.0.0.1",1))),
                "direct_tcp_bind":denied(lambda:tcp.bind(("127.0.0.1",0))),
                "udp_dns_send":denied(lambda:udp.sendto(b"fixture",("127.0.0.1",53))),
                "sendmsg_denied":denied(lambda:tcp.sendmsg([b"fixture"])),
            })
        for peer,fd in sorted(mapping.items()): exact_write(fd,message(role,peer))
        for peer,fd in sorted(mapping.items()):
            expected=message(peer,role)
            require(exact_read(fd,len(expected))==expected,"fixture exchange failed")
        return {"role":role,"effective_uid":os.geteuid(),"denials":probes,
                "exchanged_with":sorted(mapping),"seccomp_default":"EPERM","capabilities":capabilities}
    finally:
        for s in (tcp,udp):
            if s is not None: s.close()

def connected_pair():
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1",0)); listener.listen(1)
        client=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:
            client.connect(listener.getsockname())
            server,_=listener.accept()
            return client,server
        except BaseException:
            client.close(); raise

def new_loopback_namespace():
    # Never modify the existing namespace: the unshare syscall must succeed and
    # namespace identity must change first. No host firewall/route configuration.
    before=os.readlink("/proc/self/ns/net")
    libc=ctypes.CDLL(None,use_errno=True)
    libc.unshare.argtypes=[ctypes.c_int]; libc.unshare.restype=ctypes.c_int
    require(libc.unshare(0x40000000)==0,"fresh network namespace required")
    after=os.readlink("/proc/self/ns/net")
    require(before!=after,"network namespace did not change")
    def interfaces():
        return sorted(line.split(":",1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:])
    require(interfaces()==["lo"],"unexpected namespace interfaces")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        flags=fcntl.ioctl(s.fileno(),0x8913,struct.pack("16sh14x",b"lo",0))
        fcntl.ioctl(s.fileno(),0x8914,struct.pack("16sh14x",b"lo",struct.unpack("16sh14x",flags)[1]|1))
    require(interfaces()==["lo"],"unexpected interface after setup")
    require(not any(line.split()[1]=="00000000" for line in Path("/proc/net/route").read_text().splitlines()[1:] if line.split()),"unexpected IPv4 default route")
    return {"new_network_namespace":True,"interfaces":["lo"],"host_network_touched":False,
            "namespace_uid":os.geteuid(),"ipv4_default_route":False}

def qualify_inner(commit):
    candidate(commit)
    namespace=new_loopback_namespace()
    per_role={r:{} for r in ROLES}; sockets=[]; processes={}
    try:
        for a,b in EDGES:
            left,right=connected_pair()
            sockets.extend((left,right))
            per_role[a][b]=left.fileno(); per_role[b][a]=right.fileno()
        for role, mapping in per_role.items():
            processes[role]=subprocess.Popen([sys.executable,"-I",str(Path(__file__).resolve()),"worker",role,
                canonical(mapping).decode()],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                close_fds=True,pass_fds=tuple(mapping.values()),env={"PATH":"/usr/bin:/bin","LANG":"C"})
        for s in sockets: s.close()
        reports={}
        for role,p in processes.items():
            out,err=p.communicate(timeout=15)
            require(p.returncode==0,"worker failed: "+role+" "+err.decode(errors="replace")[-1000:])
            data=json.loads(out)
            require(data["role"]==role and set(data["exchanged_with"])==neighbors(role),"worker scope mismatch")
            require(len(data["denials"])==12 and set(data["denials"].values())=={"EPERM"},"missing kernel denials")
            require(all(data["capabilities"][k]==0 for k in ("effective","permitted","inheritable","ambient","bounding")) and data["capabilities"]["no_new_privs"] is True,"worker caps not zero")
            reports[role]=data
        return seal({"classification":"PHASE21B_LOOPBACK_SOCKET_CAPABILITY_FIXTURE_ONLY","candidate_commit":commit,
            "namespace":namespace,"source_sha256":sha(Path(__file__).read_bytes()),"configured_edges":len(EDGES),"successful_bidirectional_exchanges":len(EDGES),
            "role_processes":len(reports),"kernel_denial_probes":sum(len(r["denials"]) for r in reports.values()),
            "workers":reports,"distinct_os_uid_tested":len({r["effective_uid"] for r in reports.values()})==len(ROLES),
            "systemd_units_applied":False,"nftables_applied":False,"host_firewall_qualified":False,
            "external_network_tested":False,"mtls_tested_in_this_fixture":False,"production_host_isolation":"NOT_ESTABLISHED",
            "fixture_connection_supervisor_trusted":True,"provider_endpoint":None,**AUTHORITY})
    finally:
        for p in processes.values():
            if p.poll() is None: p.kill()
            p.communicate()
        for s in sockets: s.close()

def qualify(commit):
    candidate(commit)
    # Use a new user namespace to obtain scoped network-namespace setup rights.
    # The inner fixture separately creates and checks the network namespace.
    out=subprocess.run(["unshare","--user","--map-root-user","--",sys.executable,"-I",
        str(Path(__file__).resolve()),"qualify-inner","--commit",commit],
        capture_output=True,check=True,timeout=45,env={"PATH":"/usr/bin:/bin","LANG":"C"})
    result=json.loads(out.stdout)
    require(result.get("sha256")==sha(canonical({k:v for k,v in result.items() if k!="sha256"})),"qualification seal mismatch")
    require(result.get("candidate_commit")==commit and result.get("source_sha256")==sha(Path(__file__).read_bytes()),"qualification source mismatch")
    require(all(type(result.get(k)) is type(v) and result[k]==v for k,v in AUTHORITY.items()),"qualification authority mismatch")
    return result

def main():
    ap=argparse.ArgumentParser(description=__doc__); sub=ap.add_subparsers(dest="action",required=True)
    for name in ("prepare","verify"):
        p=sub.add_parser(name); p.add_argument("root",type=Path); p.add_argument("--commit",required=True)
        if name=="verify": p.add_argument("--manifest-pin",required=True)
    p=sub.add_parser("qualify"); p.add_argument("--commit",required=True); p.add_argument("--output",type=Path,required=True)
    p=sub.add_parser("qualify-inner"); p.add_argument("--commit",required=True)
    p=sub.add_parser("worker"); p.add_argument("role",choices=ROLES); p.add_argument("mapping")
    p=sub.add_parser("unit-probe"); p.add_argument("role",choices=ROLES)
    sub.add_parser("apply")
    a=ap.parse_args()
    if a.action=="apply": ap.exit(3,"DENIED: disposable proposal only; no deployment authority\n")
    if a.action=="prepare": result=prepare(a.root,a.commit)
    elif a.action=="verify": result=verify(a.root,a.commit,a.manifest_pin)
    elif a.action=="qualify":
        result=qualify(a.commit); write_new(a.output,encoded(result))
    elif a.action=="qualify-inner": result=qualify_inner(a.commit)
    else:
        result=worker(a.role,json.loads(a.mapping) if a.action=="worker" else {},a.action=="unit-probe")
    print(canonical(result).decode(),flush=True)

if __name__=="__main__":
    main()
