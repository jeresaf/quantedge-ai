"""Phase 21C.1 disposable VM qualification and pinned evidence reconciliation.

The collector is explicitly privileged, VM-only, and local. The verifier never
provisions anything or grants an entitlement. Two sequential fixture scopes are
not a deployed application or independent physical/administrative qualification.
"""
import argparse
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys
import uuid

from deployment import phase21b_boundary as b
from deployment import phase21b_host_fixture as host

BASELINE="021a0d6581bb0f63850d2bb29002f19e7a4210b6"
PRIOR_CI_RUNS=(50024068282,50024068413,50024068245,50024068216,50024068458,
               50024068186,50024068272,50024068510,50024068191,50024068196,
               50024068355,50024068205,50024068263,50024068396,50024068283,
               50024068133,50024068233,50024068525,50024068173)
ATTEST="FRESH_ISOLATED_DISPOSABLE_VM_ONLY"
SOURCE_PATHS=("deployment/phase21b_boundary.py","deployment/phase21b_host_fixture.py",
              "deployment/phase21c1_vm_acceptance.py")
PROBES=("new_ipv4_tcp","new_ipv6_tcp","new_ipv4_udp","new_unix","new_raw",
        "socketpair","filesystem_open","descriptor_dup")
CAPS=dict(effective=0,permitted=0,inheritable=0,ambient=0,bounding=0,no_new_privs=True)
MAX_REPORT=256*1024
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","PYTHONDONTWRITEBYTECODE":"1"}
REQUIRED_RUNS=2

def require(ok,msg): b.require(ok,msg)

def exact(actual,expected):
    require(type(actual) is dict and b.canonical(actual)==b.canonical(expected),"exact object mismatch")

def fields(actual,names):
    require(type(actual) is dict and set(actual)==set(names),"unexpected object fields")

def hexpin(value,n=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",value) is not None

def strict(raw):
    def unique(pairs):
        d={}
        for k,v in pairs:
            require(k not in d,"duplicate JSON key");d[k]=v
        return d
    data=json.loads(raw,object_pairs_hook=unique)
    require(b.encoded(data)==raw,"noncanonical JSON")
    return data

def read_regular(path,limit=MAX_REPORT):
    path=Path(path)
    require(path.is_file() and not path.is_symlink(),"regular non-symlink file required")
    require(path.stat().st_size<=limit,"file exceeds size bound")
    raw=path.read_bytes()
    require(len(raw)<=limit,"file exceeds size bound")
    return raw

def source_receipt(commit):
    b.candidate(commit)
    base=Path(__file__).resolve().parent.parent
    return {"candidate_commit":commit,"files":{n:b.sha(read_regular(base/n)) for n in SOURCE_PATHS}}

def verify_source(receipt,commit,pin):
    require(hexpin(pin) and b.sha(b.encoded(receipt))==pin,"source receipt pin mismatch")
    exact(receipt,source_receipt(commit))

def command(argv,check=True,timeout=15):
    return subprocess.run(argv,env=ENV,capture_output=True,check=check,timeout=timeout)

def detect(kind):
    try:
        r=command(["/usr/bin/systemd-detect-virt","--"+kind],check=False)
        val=r.stdout.decode("ascii").strip()
    except (OSError,UnicodeError,subprocess.SubprocessError):
        return "UNAVAILABLE"
    if r.returncode==1 and val=="none":return "none"
    if r.returncode==0 and re.fullmatch(r"[a-z0-9_-]{1,40}",val) and val!="none":return val
    return "UNAVAILABLE"

def python_probe():
    try:
        r=command(["/usr/bin/python3","-I","-B","-c",
                   "import ctypes,json,sys; ctypes.CDLL('libseccomp.so.2'); print(json.dumps(list(sys.version_info[:3])))"])
        v=json.loads(r.stdout)
        return v if type(v) is list and len(v)==3 and all(type(x) is int and x>=0 for x in v) else None
    except (OSError,ValueError,subprocess.SubprocessError):return None

def readiness():
    p=host.preflight();vm=detect("vm");container=detect("container");version=python_probe()
    return {"classification":"PHASE21C1_VM_PREFLIGHT_ONLY","host":p,
            "vm_detected":vm,"container_detected":container,"system_python":version,
            "ready":p["ready"] and vm not in ("none","UNAVAILABLE") and container=="none"
                    and version is not None and version[:2]>=[3,12],
            "disposability_independently_verified":False,"configuration_applied":False,**b.AUTHORITY}

def verify_preflight(p):
    fields(p,{"classification","host","vm_detected","container_detected","system_python","ready",
              "disposability_independently_verified","configuration_applied",*b.AUTHORITY})
    h=p["host"]
    fields(h,{"classification","effective_uid","systemd_pid1","tools","numeric_id_collisions","ready",
              "host_firewall_applied","configuration_applied",*b.AUTHORITY})
    tools=h["tools"];fields(tools,{"systemd-run","systemctl","nft","setpriv","git"})
    require(all(type(v) is str and v.startswith("/") and ".." not in Path(v).parts
                and len(v)<256 for v in tools.values()),"unready tool inventory")
    exact(h,{"classification":"PHASE21B_HOST_FIXTURE_PREFLIGHT_ONLY","effective_uid":0,"systemd_pid1":True,
             "tools":tools,"numeric_id_collisions":[],"ready":True,"host_firewall_applied":False,
             "configuration_applied":False,**b.AUTHORITY})
    vm=p["vm_detected"];version=p["system_python"]
    require(type(vm) is str and re.fullmatch("[a-z0-9_-]{1,40}",vm) and vm!="none","VM detection required")
    require(type(version) is list and len(version)==3 and all(type(x) is int and x>=0 for x in version)
            and version[:2]>=[3,12],"system Python and seccomp prerequisite")
    exact(p,{"classification":"PHASE21C1_VM_PREFLIGHT_ONLY","host":h,"vm_detected":vm,
             "container_detected":"none","system_python":version,"ready":True,
             "disposability_independently_verified":False,"configuration_applied":False,**b.AUTHORITY})

def root_owned(path):
    path=Path(path)
    require(path.is_absolute(),"absolute secure path required")
    for p in (path,*path.parents):
        s=p.lstat()
        require(not stat.S_ISLNK(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
                "root-owned, non-writable, non-symlink checkout/output required: "+str(p))

def secure_checkout(commit):
    b.candidate(commit)
    root=Path.cwd().resolve()
    root_owned(root)
    root_owned(root/".git")
    require(root==Path(__file__).resolve().parent.parent,"run from exact checkout root")
    git="/usr/bin/git"
    def get(*args):return command([git,*args]).stdout
    require(get("rev-parse","--show-toplevel").decode().strip()==str(root),"checkout root mismatch")
    require(get("rev-parse","HEAD").decode().strip()==commit,"checkout commit mismatch")
    branch=command([git,"symbolic-ref","-q","HEAD"],check=False)
    require(branch.returncode==1 and not branch.stdout,"detached checkout required")
    require(not get("status","--porcelain","--untracked-files=all").strip(),"checkout not clean")
    for n in SOURCE_PATHS:
        p=root/n;root_owned(p)
        require(read_regular(p)==get("show","HEAD:"+n),"source differs from Git: "+n)
    return root

def residual_units():
    r=command(["/usr/bin/systemctl","list-units","--type=service","--all","--no-legend",
               "--plain","--no-pager","qe21b-fixture-*.service"])
    return sorted(line.split()[0] for line in r.stdout.decode().splitlines() if line.strip())

def runtime_namespace():
    return os.readlink("/proc/self/ns/net")

def verify_host_report(report,commit,receipt):
    fields(report,{"classification","candidate_commit","firewall","systemd","source_sha256",
                   "probe_source_sha256","mtls_tested","application_deployed","production_host_isolation",
                   "sha256",*b.AUTHORITY})
    firewall=report["firewall"];systemd=report["systemd"]
    fields(firewall,{"namespace","distinct_uid_count","allowed","denied","matrix","listeners_preverified",
                     "packet_counters","nftables_applied_in_disposable_namespace","host_firewall_applied","rules_sha256"})
    matrix=firewall["matrix"]
    require(type(matrix) is list and len(matrix)==72,"complete 72-pair matrix required")
    wanted={(a,c):"EXCHANGED" if (a,c) in b.EDGES else "CONNECT_TIMEOUT"
            for a in b.ROLES for c in b.ROLES if a!=c}
    seen={}
    for row in matrix:
        fields(row,{"source","target","outcome"})
        a,c=row["source"],row["target"]
        require(type(a) is str and type(c) is str and (a,c) in wanted and (a,c) not in seen,"invalid/duplicate flow")
        require(row["outcome"]==wanted[a,c],"actual flow mismatch");seen[a,c]=row["outcome"]
    require(seen==wanted,"incomplete flow matrix")
    counters=firewall["packet_counters"]
    labels={"grant-"+a+"-"+c for a,c in b.EDGES}|{"denied-new-or-other"}
    fields(counters,labels)
    require(all(type(v) is int and 0<v<2**63 for v in counters.values()),"invalid packet counter")
    require(counters["denied-new-or-other"]>=65,"insufficient blocked packets")
    exact(firewall,{"namespace":{"new_network_namespace":True,"interfaces":["lo"],"host_network_touched":False,
                                 "namespace_uid":0,"ipv4_default_route":False},
                    "distinct_uid_count":9,"allowed":7,"denied":65,"matrix":matrix,
                    "listeners_preverified":9,"packet_counters":counters,
                    "nftables_applied_in_disposable_namespace":True,"host_firewall_applied":False,
                    "rules_sha256":b.sha(host.nft_rules().encode())})
    reports={}
    for role,uid in b.ROLES.items():
        reports[role]={"role":role,"effective_uid":uid,"denials":dict.fromkeys(PROBES,"EPERM"),
                       "exchanged_with":[],"seccomp_default":"EPERM","capabilities":CAPS}
    exact(systemd,{"transient_units":9,"distinct_uid_count":9,"denial_probes":72,"reports":reports,
                   "persistent_units_created":False,"persistent_users_created":False})
    exact(report,b.seal({"classification":"PHASE21B_DISPOSABLE_VM_RUNTIME_FIXTURE_ONLY","candidate_commit":commit,
                         "firewall":firewall,"systemd":systemd,
                         "source_sha256":receipt["files"]["deployment/phase21b_host_fixture.py"],
                         "probe_source_sha256":receipt["files"]["deployment/phase21b_boundary.py"],
                         "mtls_tested":False,"application_deployed":False,
                         "production_host_isolation":"NOT_ESTABLISHED",**b.AUTHORITY}))

def verify(report,commit,source_pin,report_pin):
    b.candidate(commit)
    require(hexpin(report_pin) and b.sha(b.encoded(report))==report_pin,"external report pin mismatch")
    fields(report,{"classification","candidate_commit","source_receipt","preflight","operator_attestation",
                   "trials","physical_independence","cleanup_verified","prior_ci","sha256",*b.AUTHORITY})
    receipt=report["source_receipt"];verify_source(receipt,commit,source_pin)
    p=report["preflight"];verify_preflight(p)
    trials=report["trials"];require(type(trials) is list and len(trials)==REQUIRED_RUNS,"two sequential trials required")
    ids=set()
    for i,t in enumerate(trials,1):
        fields(t,{"trial","run_id","runtime","supervisor_namespace_unchanged","residual_units_before","residual_units_after"})
        require(hexpin(t["run_id"],32) and t["run_id"] not in ids,"invalid/reused trial ID");ids.add(t["run_id"])
        verify_host_report(t["runtime"],commit,receipt)
        exact(t,{"trial":i,"run_id":t["run_id"],"runtime":t["runtime"],"supervisor_namespace_unchanged":True,
                 "residual_units_before":[],"residual_units_after":[]})
    exact(report,b.seal({"classification":"PHASE21C1_DISPOSABLE_VM_REPEAT_EVIDENCE_ONLY","candidate_commit":commit,
                         "source_receipt":receipt,"preflight":p,"operator_attestation":ATTEST,"trials":trials,
                         "physical_independence":"NOT_ESTABLISHED","cleanup_verified":"SUPERVISOR_NAMESPACE_AND_TRANSIENT_UNIT_INVENTORY_ONLY",
                         "prior_ci":{"commit":BASELINE,"successful_run_ids":list(PRIOR_CI_RUNS),
                                     "candidate_ci_verified":False,"independently_signed":False},**b.AUTHORITY}))
    return b.seal({"classification":"PHASE21C1_PINNED_VM_EVIDENCE_RECONCILED_ONLY","candidate_commit":commit,
                   "source_pin":source_pin,"report_pin":report_pin,"fixture_evidence":"PASS",
                   "trials":2,"directed_flow_checks":144,"allowed_exchanges":14,"denied_connections":130,
                   "transient_unit_runs":18,"systemd_denial_probes":144,"distinct_numeric_uids_per_trial":9,
                   "operator_attestation_verified_as_literal_only":True,"independent_execution_attestation":False,
                   "operational_acceptance":"BLOCKED","application_mtls_openbao_integration":"NOT_EXECUTED",
                   "physical_independence":"NOT_ESTABLISHED",**b.AUTHORITY})

def collect(commit,attest,source_pin,output):
    # No root operations on shared/production host; readiness is observational.
    require(attest==ATTEST,"explicit fresh isolated disposable VM attestation required")
    p=readiness();require(p["ready"],"VM not ready: "+b.canonical(p).decode());verify_preflight(p)
    root=secure_checkout(commit)
    receipt=source_receipt(commit);verify_source(receipt,commit,source_pin)
    output=Path(output)
    require(output.is_absolute() and not output.exists() and not output.is_symlink()
            and not output.resolve().is_relative_to(root),"fresh absolute external output required")
    root_owned(output.parent)
    trials=[]
    for i in range(1,REQUIRED_RUNS+1):
        before=residual_units();require(not before,"pre-existing transient fixture units")
        ns=runtime_namespace()
        trial=host.qualify(commit,host.ATTEST)
        after=residual_units();require(not after,"transient fixture unit residue")
        require(runtime_namespace()==ns,"supervisor network namespace changed")
        verify_host_report(trial,commit,receipt)
        trials.append({"trial":i,"run_id":uuid.uuid4().hex,"runtime":trial,
                       "supervisor_namespace_unchanged":True,"residual_units_before":before,"residual_units_after":after})
    secure_checkout(commit);verify_source(receipt,commit,source_pin)
    report=b.seal({"classification":"PHASE21C1_DISPOSABLE_VM_REPEAT_EVIDENCE_ONLY","candidate_commit":commit,
                   "source_receipt":receipt,"preflight":p,"operator_attestation":ATTEST,"trials":trials,
                   "physical_independence":"NOT_ESTABLISHED","cleanup_verified":"SUPERVISOR_NAMESPACE_AND_TRANSIENT_UNIT_INVENTORY_ONLY",
                   "prior_ci":{"commit":BASELINE,"successful_run_ids":list(PRIOR_CI_RUNS),
                               "candidate_ci_verified":False,"independently_signed":False},**b.AUTHORITY})
    raw=b.encoded(report);require(len(raw)<=MAX_REPORT,"oversize report")
    verify(report,commit,source_pin,b.sha(raw));b.write_new(output,raw)
    return {"report_sha256":b.sha(raw),"candidate_commit":commit,"classification":"PHASE21C1_REPORT_COLLECTED_ONLY",**b.AUTHORITY}

def main():
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest="action",required=True)
    sub.add_parser("preflight")
    rc=sub.add_parser("source-receipt");rc.add_argument("--commit",required=True)
    c=sub.add_parser("collect");c.add_argument("--commit",required=True);c.add_argument("--source-pin",required=True)
    c.add_argument("--attest",required=True);c.add_argument("--output",type=Path,required=True)
    v=sub.add_parser("verify");v.add_argument("--commit",required=True);v.add_argument("--source-pin",required=True)
    v.add_argument("--report-pin",required=True);v.add_argument("--report",type=Path,required=True)
    v.add_argument("--output",type=Path,required=True)
    sub.add_parser("admit")
    a=ap.parse_args()
    if a.action=="admit":ap.exit(3,"DENIED: no operational admission authority\n")
    if a.action=="preflight":result=readiness()
    elif a.action=="source-receipt":result=source_receipt(a.commit)
    elif a.action=="collect":result=collect(a.commit,a.attest,a.source_pin,a.output)
    else:
        require(not a.output.exists() and not a.output.is_symlink(),"fresh verification output required")
        raw=read_regular(a.report);require(b.sha(raw)==a.report_pin,"external report pin mismatch")
        result=verify(strict(raw),a.commit,a.source_pin,a.report_pin);b.write_new(a.output,b.encoded(result))
    print(b.canonical(result).decode(),flush=True)

if __name__=="__main__":main()
