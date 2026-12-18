"""Privileged disposable supervisor of the C6 real OpenBao audited cutover.

Only fixed fault commands on a bounded private child pipe. No network
management outside the fresh namespace, no secrets in reports or pipe.
"""
import argparse
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tempfile

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_evidence as c3
from deployment import phase21c4_audit as a
from deployment import phase21c4_qualification as q4
from deployment import phase21c4_transfer as transfer
from deployment import phase21c5_events as events
from deployment import phase21c6_openbao as c6

MODULE="deployment.phase21c6_hosted"
BINARY_PIN="3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8"
require=b.require
PIPE_LIMIT=1024


def read_line(stream,timeout):
    require(bool(select.select([stream],[],[],timeout)[0]),"fixture supervisor pipe timeout")
    raw=stream.readline(PIPE_LIMIT+1)
    require(0<len(raw)<=PIPE_LIMIT and raw.endswith(b"\n"),"bounded pipe record required")
    return o.json_strict(raw)


def write_line(stream,obj):
    raw=b.encoded(obj)
    require(len(raw)<=PIPE_LIMIT,"fixture control record too large")
    stream.write(raw)
    stream.flush()


class ChildControl:
    def __init__(self,root,trust_pin,commit):
        self.root=root
        self.trust_pin=trust_pin
        self.commit=commit
        self.index=0

    def fault(self,command):
        require(self.index<len(c6.FAULTS) and command==c6.FAULTS[self.index],"unexpected child fault")
        write_line(sys.stdout.buffer,{"fault":command})
        require(read_line(sys.stdin.buffer,15)=={"ok":True},"supervisor did not acknowledge fault")
        self.index+=1


class FaultSequence:
    """Exact ordered fault inventory; no command/path/UID parameters from child."""
    def __init__(self):
        self.index=0

    def command(self,obj):
        require(type(obj) is dict and set(obj)=={"fault"} and self.index<len(c6.FAULTS) and
                obj["fault"]==c6.FAULTS[self.index],"unexpected supervisor fault command")
        self.index+=1
        return obj["fault"]

    def complete(self):
        require(self.index==len(c6.FAULTS),"incomplete fault inventory")


def worker(root,trust_pin,commit,binary,out):
    from deployment.phase21_process_isolation import identity
    from deployment.phase21_transport_identity import qualify as transport
    identity(os.getpid(),a.UIDS["producer"])
    q4.isolated()
    require(b.sha(o.regular(binary,256*1024*1024))==BINARY_PIN,"unexpected Bao binary")
    control=ChildControl(root,trust_pin,commit)
    report=transport(binary,commit,c6=control)
    require(control.index==len(c6.FAULTS),"child fault inventory incomplete")
    b.write_new(out,b.encoded(report))
    write_line(sys.stdout.buffer,{"done":True})


def exercise_fault(f,command):
    if command=="stop-witness":
        f.stop("witness")
    elif command=="start-witness":
        f.start("witness")
        from deployment.phase21_process_isolation import identity
        identity(f.processes["witness"].pid,a.UIDS["witness"])
    elif command=="pause-sink-a":
        p=f.processes["sink-a"]
        require(p.poll() is None,"sink not live")
        p.send_signal(signal.SIGSTOP)
    elif command=="resume-sink-a":
        p=f.processes["sink-a"]
        require(p.poll() is None,"sink not live")
        p.send_signal(signal.SIGCONT)
    else:
        raise ValueError("invalid fixture fault")


def verify_transport(report,commit):
    c3.legacy_seal(report)
    require(report.get("classification")=="PHASE21_MTLS_BROKER_ISOLATED_FIXTURE_ONLY" and
            report.get("candidate_commit")==commit and report.get("same_uid_loopback_fixture") is True and
            report.get("actual_provider_credential_loaded") is False and report.get("provider_connected") is False and
            report.get("promotion")=="BLOCKED" and report.get("independent_D7")=="BLOCKED","transport scope")
    lifecycle=report["certificate_lifecycle_qualification"]
    c3.hosted_nested(lifecycle["live_rotation_qualification"])
    return c6.verify_nested(lifecycle["audited_native_rotation_qualification"],commit)


def validate_public(archive,archive_pin,report):
    with tempfile.TemporaryDirectory(prefix="qe21c6-verify-") as tmp:
        target=Path(tmp)/"checked"
        result=transfer.receive(archive,target,archive_pin,report["trust_pin"],report["checkpoint_pin"],events.validate)
        pins=o.json_strict((target/"trust.json").read_bytes())
        chain=o.events(o.load_log(target/"sink-a","sink-a",pins["sink-a"],events.validate))
        tail=events.history(chain)
        require(result["events"]==3 and result["signed_records"]==6 and
                chain[0]["binding_sha256"]==report["initial_binding_sha256"] and
                tail["binding_sha256"]==report["replacement_binding_sha256"] and tail["phase"]=="ACTIVATE" and
                tail["generation"]==2,"public native binding history mismatch")
    return result


def qualify(commit,binary,out,archive_output):
    b.candidate(commit)
    q4.isolated()
    require(os.geteuid()==0 and os.getpid()!=1 and os.getppid()==1,"isolated supervisor required")
    require(not out.exists() and not archive_output.exists(),"fresh outputs")
    require(b.sha(o.regular(binary,256*1024*1024))==BINARY_PIN,"pinned Bao binary required")
    with tempfile.TemporaryDirectory(prefix="qe21c6-",dir="/tmp") as td:
        root=Path(td)
        f=q4.Fixture(root,True,rotation=True)
        try:
            for n in o.NAMES:
                f.start(n)
            from deployment.phase21_process_isolation import identity
            for n in o.NAMES:
                identity(f.processes[n].pid,a.UIDS[n])
            trust_pin=b.sha(a.trust(root)[0])
            genesis=f.checkpoint()
            f.run("producer","init-producer","--pin",genesis["sha256"])
            # Immutable fixture copy readable by producer, unlike runner's
            # private download. Supervisor pins both before worker execution.
            exe=root/"bao"
            shutil.copyfile(binary,exe)
            exe.chmod(0o555)
            require(b.sha(o.regular(exe,256*1024*1024))==BINARY_PIN,"copied binary mismatch")
            result_path=root/"producer"/"transport.json"
            # Verify actual private audit storage denials from producer/reader.
            spec={"files":[str(root/n/"key.pem") for n in o.NAMES],
                  "dirs":[str(root/n) for n in o.NAMES],"pids":[f.processes[n].pid for n in o.NAMES]}
            require(f.run("producer","probe","--request",b.canonical(spec).decode())=={"denied":True},"producer custody denial")
            require(f.run("reader","probe","--request",b.canonical(spec).decode())=={"denied":True},"reader custody denial")
            cmd,env=f.command("producer",MODULE,("worker","--root",root,"--trust-pin",trust_pin,"--commit",commit,
                                                 "--binary",exe,"--output",result_path))
            seq=FaultSequence()
            p=subprocess.Popen(cmd,env=env,cwd=f.source,umask=0o077,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE,bufsize=0)
            try:
                while True:
                    obj=read_line(p.stdout,180)
                    if obj=={"done":True}:
                        seq.complete()
                        break
                    exercise_fault(f,seq.command(obj))
                    write_line(p.stdin,{"ok":True})
                require(p.wait(timeout=10)==0,"C6 worker failed after completion")
            except BaseException as exc:
                # Worker diagnostics are bounded and must never include raw
                # Bao output; the fixture raises case names/statuses only.
                if p.poll() is None:
                    p.kill()
                _,err=p.communicate(timeout=5)
                raise ValueError("C6 worker failed: "+str(exc)+" "+err.decode(errors="replace")[-1800:]) from None
            finally:
                if p.poll() is None:
                    p.kill()
                for stream in (p.stdin,p.stdout,p.stderr):
                    if not stream.closed:
                        stream.close()
                p.wait(timeout=5)
            raw=o.regular(result_path,2*1024*1024)
            transport_report=o.json_strict(raw)
            report=verify_transport(transport_report,commit)
            require(report["trust_pin"]==trust_pin and f.checkpoint()["sha256"]==report["checkpoint_pin"],
                    "supervisor checkpoint mismatch")
            archive,archive_pin=f.pack("native-final",report["checkpoint_pin"],trust_pin)
            received=f.transfer_copy(archive,"native-final.zip")
            receipt=f.receive(received,"restored",report["checkpoint_pin"],trust_pin,archive_pin)
            require(receipt["events"]==3 and receipt["signed_records"]==6 and receipt["rotation_generation"]==2,
                    "distinct recipient did not verify native rotation archive")
            validate_public(archive,archive_pin,report)
            raw_archive=o.regular(archive,transfer.LIMIT)
            require(b.sha(raw_archive)==archive_pin,"retained archive mismatch")
            b.write_new(archive_output,raw_archive)
            result=b.seal({"classification":"PHASE21C6_DISTINCT_UID_NATIVE_AUDIT_SUPERVISOR_FIXTURE_ONLY",
                           "candidate_commit":commit,"binary_sha256":BINARY_PIN,"transport_qualification":transport_report,
                           "public_archive_sha256":archive_pin,"trust_pin":trust_pin,
                           "checkpoint_pin":report["checkpoint_pin"],"fault_commands":list(c6.FAULTS),
                           "producer_reader_private_audit_keys_denied":True,"distinct_recipient_verified":True,
                           "recipient_same_physical_host":True,"independent_execution_attestation":False,**b.AUTHORITY})
            b.write_new(out,b.encoded(result))
            return result
        finally:
            f.close()


def verify(report,report_pin,commit,archive):
    b.candidate(commit)
    require(type(report) is dict and o.hexval(report_pin) and b.sha(b.encoded(report))==report_pin,"external report pin")
    transport_report=report["transport_qualification"]
    nested=verify_transport(transport_report,commit)
    archive_pin=report["public_archive_sha256"]
    require(o.hexval(archive_pin) and archive_pin!=o.ZERO,"archive SHA-256 pin")
    expected=b.seal({"classification":"PHASE21C6_DISTINCT_UID_NATIVE_AUDIT_SUPERVISOR_FIXTURE_ONLY",
                     "candidate_commit":commit,"binary_sha256":BINARY_PIN,"transport_qualification":transport_report,
                     "public_archive_sha256":archive_pin,"trust_pin":nested["trust_pin"],
                     "checkpoint_pin":nested["checkpoint_pin"],"fault_commands":list(c6.FAULTS),
                     "producer_reader_private_audit_keys_denied":True,"distinct_recipient_verified":True,
                     "recipient_same_physical_host":True,"independent_execution_attestation":False,**b.AUTHORITY})
    require(b.canonical(report)==b.canonical(expected),"C6 supervisor report mismatch")
    validate_public(archive,archive_pin,nested)
    return b.seal({"classification":"PHASE21C6_PINNED_NATIVE_FIXTURE_AND_PUBLIC_ARCHIVE_VERIFIED_ONLY",
                   "candidate_commit":commit,"report_pin":report_pin,"public_archive_sha256":archive_pin,
                   "native_cases":nested["case_count"],"prior_c3_native_cases":len(c3.HOSTED_CASES),
                   "distinct_audit_uid":True,"broker_and_openbao_same_uid":True,
                   "independent_execution_attestation":False,**b.AUTHORITY})


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("qualify","worker","verify"))
    p.add_argument("--commit",required=True)
    p.add_argument("--binary",type=Path)
    p.add_argument("--root",type=Path)
    p.add_argument("--trust-pin")
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--archive",type=Path)
    p.add_argument("--report",type=Path)
    p.add_argument("--report-pin")
    args=p.parse_args()
    if args.action=="worker":
        worker(args.root,args.trust_pin,args.commit,args.binary,args.output)
        return
    if args.action=="qualify":
        report=qualify(args.commit,args.binary,args.output,args.archive)
        nested=report["transport_qualification"]["certificate_lifecycle_qualification"]["audited_native_rotation_qualification"]
        print(b.canonical({"classification":report["classification"],"case_count":nested["case_count"]}).decode())
    else:
        result=verify(o.json_strict(o.regular(args.report,2*1024*1024)),args.report_pin,args.commit,args.archive)
        b.write_new(args.output,b.encoded(result))
        print(b.canonical(result).decode())


if __name__=="__main__":
    main()
