"""Phase 21C.2 actual integrated fixture collector and fail-closed report verifier.

A C1 report, trusted source/report pins and a fresh disposable VM are mandatory.
The collector never downloads a binary, never accepts a remote endpoint and
never applies a firewall to the supervisor namespace.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

from deployment import phase21b_boundary as b
from deployment import phase21c1_vm_acceptance as c1
from deployment import phase21c2_network as network

BASELINE="218ac7dc185a876eb236a0f4dd42424a7a1a6d48"
C1_SOURCE_PIN="a24b79bd2cacb37738bf3b2f6e521e0a2d3bef08d93ff804bd09e06d61fc9e0d"
RELEASE_PIN="131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd"
BINARY_PIN="3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8"
RELEASE_NAME="openbao_2.7.3_linux_amd64.tar.gz"
ATTEST=c1.ATTEST
SOURCES=tuple(sorted(set(c1.SOURCE_PATHS)|{
    "deployment/phase21c2_network.py","deployment/phase21c2_integrated_acceptance.py",
    "deployment/phase21_process_isolation.py","deployment/phase21_transport_identity.py",
    "deployment/phase21_openbao_fixture.py","deployment/phase21_workload_identity.py",
    "quantedge/phase21_identity.py","quantedge/phase20_register.py",
    "quantedge/experiment_registry.py","quantedge/point_in_time_fixture.py"}))
MAX_ARCHIVE=128*1024*1024
MAX_BINARY=256*1024*1024
ENV=c1.ENV
MODULE="deployment.phase21c2_integrated_acceptance"

def require(ok,msg):b.require(ok,msg)

def source_receipt(commit):
    b.candidate(commit);root=Path(__file__).resolve().parent.parent
    return {"candidate_commit":commit,"files":{p:b.sha(c1.read_regular(root/p))
                                                 for p in SOURCES}}

def verify_source(commit,pin):
    src=source_receipt(commit)
    require(c1.hexpin(pin) and b.sha(b.encoded(src))==pin,"source pin mismatch")
    return src

def verify_c1(path,pin):
    raw=c1.read_regular(path);require(c1.hexpin(pin) and b.sha(raw)==pin,"C1 report pin mismatch")
    return c1.verify(c1.strict(raw),BASELINE,C1_SOURCE_PIN,pin)

def copied_file(source,dest,limit,expected):
    # Bounded copy from a regular non-symlink path, verify bytes in private root
    # directory before parsing or executing. No archive member is extracted by path.
    source=Path(source);dest=Path(dest)
    s=source.lstat()
    require(stat.S_ISREG(s.st_mode) and 0<s.st_size<=limit,"invalid bounded input file")
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=limit,"invalid opened input")
        size=0;digest=hashlib.sha256()
        with os.fdopen(fd,"rb",closefd=False) as f,dest.open("xb") as out:
            while True:
                block=f.read(1024*1024)
                if not block:break
                size+=len(block);require(size<=limit,"input grew beyond bound")
                digest.update(block);out.write(block)
        require(size==st.st_size and digest.hexdigest()==expected,"pinned input digest mismatch")
    finally:os.close(fd)

def extract_binary(archive,root):
    pinned=root/"release.tar.gz";binary=root/"bao"
    copied_file(archive,pinned,MAX_ARCHIVE,RELEASE_PIN)
    # Only the previously signed and pinned archive may reach the tar parser.
    # Exact one regular executable member, no extractall, no path traversal.
    with tarfile.open(pinned,"r:gz") as t:
        members=t.getmembers();require(1<=len(members)<=64,"unexpected archive inventory")
        require(all(not m.issym() and not m.islnk() and (m.isfile() or m.isdir())
                    and not m.name.startswith("/") and ".." not in Path(m.name).parts
                    for m in members),"unsafe archive member")
        hits=[m for m in members if m.name in ("bao","./bao")]
        require(len(hits)==1 and hits[0].isfile() and 0<hits[0].size<=MAX_BINARY,"exact bounded Bao member required")
        src=t.extractfile(hits[0]);require(src is not None,"binary unavailable")
        h=hashlib.sha256();total=0
        with src,binary.open("xb") as out:
            while True:
                block=src.read(1024*1024)
                if not block:break
                total+=len(block);require(total<=MAX_BINARY,"binary too large")
                h.update(block);out.write(block)
        require(total==hits[0].size and h.hexdigest()==BINARY_PIN,"binary hash mismatch")
    binary.chmod(0o500)
    return binary

def verify_runtime(report,commit):
    require(type(report) is dict,"runtime object required")
    expected={**BASE_RUNTIME,"candidate_commit":commit}
    network_report=report.get("integrated_network")
    network.verify_report(network_report)
    for k in ("backend_audit_event_count","front_audit_event_count"):
        n=report.get(k);require(type(n) is int and 0<n<10000,"invalid audit count")
        require(n>=BASE_AUDIT_MIN[k],"audit event coverage below baseline")
        expected[k]=n
    expected.update({"classification":"PHASE21C2_INTEGRATED_DISTINCT_UID_MTLS_OPENBAO_NETWORK_FIXTURE_ONLY",
                     "case_count":61,"cases":BASE_CASES+[{"case":k,"http_status":v} for k,v in network.APP_CASES.items()],
                     "integrated_network":network_report})
    c1.exact(report,expected)

def verify(report,commit,source_pin,report_pin,c1_report,c1_pin):
    require(type(report) is dict,"report object required")
    require(c1.hexpin(report_pin) and b.sha(b.encoded(report))==report_pin,"external report pin mismatch")
    receipt=verify_source(commit,source_pin);prior=verify_c1(c1_report,c1_pin)
    runtime=report.get("runtime");require(type(runtime) is dict,"runtime report required")
    verify_runtime(runtime,commit)
    pre=report.get("preflight");c1.verify_preflight(pre)
    expected=b.seal({"classification":"PHASE21C2_ACTUAL_INTEGRATED_FIXTURE_EVIDENCE_ONLY","candidate_commit":commit,
                     "source_receipt":receipt,"c1_predecessor_commit":BASELINE,"c1_report_pin":c1_pin,
                     "c1_verification_sha256":prior["sha256"],"preflight":pre,"operator_attestation":ATTEST,
                     "release_archive_sha256":RELEASE_PIN,"extracted_binary_sha256":BINARY_PIN,
                     "supervisor_namespace_unchanged":True,"runtime":runtime,
                     "production_application_deployed":False,"independent_execution_attestation":False,
                     "operational_acceptance":"BLOCKED",**b.AUTHORITY})
    c1.exact(report,expected)
    return b.seal({"classification":"PHASE21C2_PINNED_INTEGRATED_FIXTURE_EVIDENCE_RECONCILED_ONLY",
                   "candidate_commit":commit,"report_pin":report_pin,"fixture_evidence":"PASS",
                   "role_principals":10,"actual_openbao_mtls":True,"directed_tcp_checks":22,
                   "allowed_connections":4,"denied_connections":18,"post_policy_application_cases":8,
                   "existing_fixture_cases":53,"uid_custody_denial_probes":1028,
                   "independent_execution_attestation":False,"operational_acceptance":"BLOCKED",
                   "production_application_deployed":False,**b.AUTHORITY})

def run_child(args,timeout):
    return subprocess.run(args,env=ENV,capture_output=True,check=True,timeout=timeout)

def inner(commit,binary,parent_pidns,source_pin,c1_report,c1_pin,attest):
    require(os.geteuid()==0 and os.getpid()!=1 and os.getppid()==1 and
            os.readlink("/proc/self/ns/pid")!=parent_pidns,"fresh PID namespace child required")
    require(attest==ATTEST,"disposable fixture attestation required")
    root=c1.secure_checkout(commit);verify_source(commit,source_pin);verify_c1(c1_report,c1_pin)
    require(Path(binary).is_absolute() and not Path(binary).resolve().is_relative_to(root),"external pinned binary required")
    c1.root_owned(binary)
    require(Path(binary).is_file() and 0<Path(binary).stat().st_size<=MAX_BINARY,"invalid binary")
    with Path(binary).open("rb") as stream:
        require(hashlib.file_digest(stream,"sha256").hexdigest()==BINARY_PIN,"wrong extracted binary")
    before=os.readlink("/proc/self/ns/net")
    b.new_loopback_namespace() # creates and checks a truly new namespace itself
    after=os.readlink("/proc/self/ns/net")
    boundary=network.Boundary(before,after)
    # Import only here: preflight and offline verifier need no application deps.
    from deployment import phase21_process_isolation as app
    return app.qualify(binary,commit,network=boundary)

def collect(commit,source_pin,c1_report,c1_pin,archive,attest,output):
    require(attest==ATTEST,"explicit disposable VM attestation required")
    p=c1.readiness();require(p["ready"],"VM not ready");c1.verify_preflight(p)
    root=c1.secure_checkout(commit);receipt=verify_source(commit,source_pin)
    for n in SOURCES:
        path=root/n;c1.root_owned(path)
        require(c1.read_regular(path)==c1.command(["/usr/bin/git","show","HEAD:"+n]).stdout,"source differs from Git")
    c1_report=Path(c1_report).absolute();prior=verify_c1(c1_report,c1_pin)
    output=Path(output)
    require(output.is_absolute() and not output.exists() and not output.is_symlink()
            and not output.resolve().is_relative_to(root),"fresh external output required")
    c1.root_owned(output.parent)
    # Predecessor evidence and source are verified BEFORE any privileged fixture.
    with tempfile.TemporaryDirectory(prefix="qe21c2-",dir=output.parent) as td:
        binary=extract_binary(archive,Path(td))
        net=os.readlink("/proc/self/ns/net");pid=os.readlink("/proc/self/ns/pid")
        r=run_child(["/usr/bin/unshare","--pid","--fork","--mount-proc","--kill-child",
                     "/usr/bin/python3","-B","-m",MODULE,"init","--commit",commit,
                     "--binary",str(binary),"--parent-pidns",pid,"--source-pin",source_pin,
                     "--c1-report",str(c1_report),"--c1-report-pin",c1_pin,"--attest",ATTEST],timeout=300)
        require(os.readlink("/proc/self/ns/net")==net and os.readlink("/proc/self/ns/pid")==pid,
                "supervisor namespace changed")
        require(0<len(r.stdout)<=c1.MAX_REPORT,"invalid inner report size")
        runtime=c1.strict(r.stdout);verify_runtime(runtime,commit)
    c1.secure_checkout(commit);verify_source(commit,source_pin)
    report=b.seal({"classification":"PHASE21C2_ACTUAL_INTEGRATED_FIXTURE_EVIDENCE_ONLY","candidate_commit":commit,
                   "source_receipt":receipt,"c1_predecessor_commit":BASELINE,"c1_report_pin":c1_pin,
                   "c1_verification_sha256":prior["sha256"],"preflight":p,"operator_attestation":ATTEST,
                   "release_archive_sha256":RELEASE_PIN,"extracted_binary_sha256":BINARY_PIN,
                   "supervisor_namespace_unchanged":True,"runtime":runtime,
                   "production_application_deployed":False,"independent_execution_attestation":False,
                   "operational_acceptance":"BLOCKED",**b.AUTHORITY})
    raw=b.encoded(report);pin=b.sha(raw)
    require(len(raw)<=c1.MAX_REPORT,"report too large")
    verify(report,commit,source_pin,pin,c1_report,c1_pin)
    b.write_new(output,raw)
    return {"classification":"PHASE21C2_REPORT_COLLECTED_ONLY","candidate_commit":commit,"report_sha256":pin,**b.AUTHORITY}

def main():
    ap=argparse.ArgumentParser(description=__doc__);s=ap.add_subparsers(dest="action",required=True)
    s.add_parser("preflight");s.add_parser("admit")
    receipt=s.add_parser("source-receipt");receipt.add_argument("--commit",required=True)
    for action in ("collect","verify"):
        q=s.add_parser(action);q.add_argument("--commit",required=True);q.add_argument("--source-pin",required=True)
        q.add_argument("--c1-report",type=Path,required=True);q.add_argument("--c1-report-pin",required=True);q.add_argument("--output",type=Path,required=True)
        if action=="collect":q.add_argument("--archive",type=Path,required=True);q.add_argument("--attest",required=True)
        else:q.add_argument("--report",type=Path,required=True);q.add_argument("--report-pin",required=True)
    for action in ("init","inner"):
        q=s.add_parser(action);q.add_argument("--commit",required=True);q.add_argument("--binary",type=Path,required=True)
        q.add_argument("--parent-pidns",required=True);q.add_argument("--source-pin",required=True)
        q.add_argument("--c1-report",type=Path,required=True);q.add_argument("--c1-report-pin",required=True);q.add_argument("--attest",required=True)
    a=ap.parse_args()
    if a.action=="admit":ap.exit(3,"DENIED: no operational admission authority\n")
    elif a.action=="preflight":r=c1.readiness()
    elif a.action=="source-receipt":r=source_receipt(a.commit)
    elif a.action=="collect":r=collect(a.commit,a.source_pin,a.c1_report,a.c1_report_pin,a.archive,a.attest,a.output)
    elif a.action=="verify":
        require(not a.output.exists() and not a.output.is_symlink(),"fresh output required")
        raw=c1.read_regular(a.report);require(b.sha(raw)==a.report_pin,"external report pin mismatch")
        r=verify(c1.strict(raw),a.commit,a.source_pin,a.report_pin,a.c1_report,a.c1_report_pin);b.write_new(a.output,b.encoded(r))
    elif a.action=="init":
        require(os.geteuid()==0 and os.getpid()==1 and os.readlink("/proc/self/ns/pid")!=a.parent_pidns,"private PID namespace init required")
        q=run_child(["/usr/bin/python3","-B","-m",MODULE,"inner","--commit",a.commit,
                     "--binary",str(a.binary),"--parent-pidns",a.parent_pidns,"--source-pin",a.source_pin,
                     "--c1-report",str(a.c1_report),"--c1-report-pin",a.c1_report_pin,"--attest",a.attest],timeout=280);r=c1.strict(q.stdout)
    else:r=inner(a.commit,a.binary,a.parent_pidns,a.source_pin,a.c1_report,a.c1_report_pin,a.attest)
    print(b.canonical(r).decode(),flush=True)

# Exact prior qualified process-fixture inventory, not new evidence.
BASE_RUNTIME = {'actual_api_spend': 0,
 'actual_openbao_mtls': True,
 'actual_provider_credential_loaded': False,
 'economic_evaluations': 0,
 'holdout_accessed': False,
 'independent_D7': 'BLOCKED',
 'model_calls': 0,
 'new_attempts_authorized': 0,
 'no_persistent_accounts_created': True,
 'non_root_runtime_processes': True,
 'principals': {'auditor': {'capabilities': 0,
                            'gid': 11004,
                            'no_new_privs': True,
                            'supplementary_groups': 0,
                            'uid': 11004},
                'broker': {'capabilities': 0,
                           'gid': 11009,
                           'no_new_privs': True,
                           'supplementary_groups': 0,
                           'uid': 11009},
                'custodian': {'capabilities': 0,
                              'gid': 11003,
                              'no_new_privs': True,
                              'supplementary_groups': 0,
                              'uid': 11003},
                'dashboard': {'capabilities': 0,
                              'gid': 11006,
                              'no_new_privs': True,
                              'supplementary_groups': 0,
                              'uid': 11006},
                'gateway': {'capabilities': 0,
                            'gid': 11002,
                            'no_new_privs': True,
                            'supplementary_groups': 0,
                            'uid': 11002},
                'ledger': {'capabilities': 0,
                           'gid': 11005,
                           'no_new_privs': True,
                           'supplementary_groups': 0,
                           'uid': 11005},
                'openbao': {'capabilities': 0,
                            'gid': 11010,
                            'no_new_privs': True,
                            'supplementary_groups': 0,
                            'uid': 11010},
                'orchestrator': {'capabilities': 0,
                                 'gid': 11001,
                                 'no_new_privs': True,
                                 'supplementary_groups': 0,
                                 'uid': 11001},
                'recovery': {'capabilities': 0,
                             'gid': 11007,
                             'no_new_privs': True,
                             'supplementary_groups': 0,
                             'uid': 11007},
                'unregistered': {'capabilities': 0,
                                 'gid': 11008,
                                 'no_new_privs': True,
                                 'supplementary_groups': 0,
                                 'uid': 11008}},
 'probe_counts': {'cross_process_denials': 360,
                  'directory_denials': 190,
                  'file_read_write_denials': 478},
 'production_admission': False,
 'production_host_isolation': 'NOT_ESTABLISHED',
 'promotion': 'BLOCKED',
 'provider_connected': False,
 'real_data_acquired': False,
 'real_orders': 0,
 'release_authorized': False,
 'research_admission': False,
 'root_or_kernel_compromise': 'OUT_OF_SCOPE',
 'root_owned_read_only_credentials': True,
 'trusted_broker_process_contains_all_role_tokens': True,
 'zero_capabilities_no_new_privs': True}
BASE_CASES = [{'case': 'initialize', 'http_status': 200},
 {'case': 'unseal', 'http_status': 200},
 {'case': 'audit_enable', 'http_status': 204},
 {'case': 'mount', 'http_status': 204},
 {'case': 'cas_required', 'http_status': 204},
 {'case': 'policy_auditor', 'http_status': 204},
 {'case': 'policy_custodian', 'http_status': 204},
 {'case': 'policy_gateway', 'http_status': 204},
 {'case': 'cert_enable', 'http_status': 204},
 {'case': 'enroll_gateway', 'http_status': 204},
 {'case': 'enroll_custodian', 'http_status': 204},
 {'case': 'enroll_auditor', 'http_status': 204},
 {'case': 'kernel_credential_and_process_denials_orchestrator',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 52,
  'pass': True},
 {'case': 'direct_backend_tls_denied_orchestrator', 'pass': True},
 {'case': 'kernel_credential_and_process_denials_gateway',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 48,
  'pass': True},
 {'case': 'direct_backend_tls_denied_gateway', 'pass': True},
 {'case': 'kernel_credential_and_process_denials_custodian',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 48,
  'pass': True},
 {'case': 'direct_backend_tls_denied_custodian', 'pass': True},
 {'case': 'kernel_credential_and_process_denials_auditor',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 48,
  'pass': True},
 {'case': 'direct_backend_tls_denied_auditor', 'pass': True},
 {'case': 'kernel_credential_and_process_denials_ledger',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 52,
  'pass': True},
 {'case': 'direct_backend_tls_denied_ledger', 'pass': True},
 {'case': 'kernel_credential_and_process_denials_dashboard',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 52,
  'pass': True},
 {'case': 'direct_backend_tls_denied_dashboard', 'pass': True},
 {'case': 'kernel_credential_and_process_denials_recovery',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 52,
  'pass': True},
 {'case': 'direct_backend_tls_denied_recovery', 'pass': True},
 {'case': 'kernel_credential_and_process_denials_unregistered',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 48,
  'pass': True},
 {'case': 'direct_backend_tls_denied_unregistered', 'pass': True},
 {'case': 'kernel_credential_and_process_denials_broker',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 34,
  'pass': True},
 {'case': 'kernel_credential_and_process_denials_openbao',
  'cross_process_denials': 36,
  'directory_denials': 19,
  'file_read_write_denials': 44,
  'pass': True},
 {'case': 'distinct_uid_create', 'http_status': 200},
 {'case': 'distinct_uid_gateway_read', 'http_status': 200},
 {'case': 'distinct_uid_auditor_metadata', 'http_status': 200},
 {'case': 'distinct_uid_role_denial_33', 'http_status': 403},
 {'case': 'distinct_uid_role_denial_34', 'http_status': 403},
 {'case': 'distinct_uid_role_denial_35', 'http_status': 403},
 {'case': 'distinct_uid_role_denial_36', 'http_status': 403},
 {'case': 'distinct_uid_role_denial_37', 'http_status': 403},
 {'case': 'distinct_uid_role_denial_38', 'http_status': 403},
 {'case': 'distinct_uid_role_denial_39', 'http_status': 403},
 {'case': 'distinct_uid_role_denial_40', 'http_status': 403},
 {'case': 'distinct_uid_role_denial_41', 'http_status': 403},
 {'case': 'no_policy_front_denied_orchestrator', 'http_status': None},
 {'case': 'no_policy_front_denied_ledger', 'http_status': None},
 {'case': 'no_policy_front_denied_dashboard', 'http_status': None},
 {'case': 'no_policy_front_denied_recovery', 'http_status': None},
 {'case': 'no_policy_front_denied_unregistered', 'http_status': 403},
 {'case': 'caller_bearer_injection_denied', 'http_status': 403},
 {'case': 'distinct_uid_rotate', 'http_status': 200},
 {'case': 'distinct_uid_stale_cas_denied', 'http_status': 400},
 {'case': 'distinct_uid_final_state', 'http_status': 200},
 {'case': 'remove_root_authority', 'http_status': 204},
 {'case': 'revoked_root_denied', 'http_status': 403}]
BASE_AUDIT_MIN = {'backend_audit_event_count': 42, 'front_audit_event_count': 23}

if __name__=="__main__":main()
