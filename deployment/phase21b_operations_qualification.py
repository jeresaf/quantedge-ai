"""Explicit local Phase 21B.5/6 qualification; no real deployment."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from deployment import phase21b_operations as o
from deployment import phase21b_boundary as b

def abrupt(root,clock,stage):
    r=subprocess.run([sys.executable,"-m","deployment.phase21b_operations","fault-worker",str(root),str(clock),stage],
                     env=o.ENV,capture_output=True,timeout=35)
    o.require(r.returncode==97,"child did not exit at injected durable boundary: "+stage)

def qualify(commit,public_export):
    b.candidate(commit);cases=[];now=1000
    def check(name,ok):
        o.require(ok,"qualification failed: "+name);cases.append(name)
    def reject(name,fn):
        try:fn()
        except (ValueError,RuntimeError,OSError,subprocess.SubprocessError):check(name,True)
        else:raise ValueError("expected rejection: "+name)
    def phases(c):
        logs=c.audit.logs();a,z=(o.events(logs[n]) for n in o.SINKS)
        o.require(a==z,"audit logs differ")
        return [x["phase"] for x in a]
    def active(c,digest,clock):
        s=c.read()
        return s["mode"]=="ACTIVE" and s["config_sha256"]==digest and c.monitor(clock)["fixture_admission"] is True
    with tempfile.TemporaryDirectory(prefix="qe21b-ops-") as td:
        root=Path(td)
        c=o.Controller.create(root/"normal",now)
        check("initial_dual_checkpoint_healthy",active(c,o.CONFIGS["baseline"],now))
        check("three_independent_fixture_keypairs",len(set(c.audit.trust.values()))==3)
        check("heartbeat_staleness_denied",c.monitor(now+61)["reason"]=="STALE_HEARTBEAT" and not c.monitor(now+61)["fixture_admission"])
        check("clock_rollback_denied",c.monitor(now-1)["reason"]=="CLOCK_INVALID_OR_ROLLBACK" and not c.monitor(now-1)["fixture_admission"])
        c.heartbeat(now+61)
        check("explicit_audited_heartbeat_restores_health",active(c,o.CONFIGS["baseline"],now+61))
        c.apply(o.CONFIGS["candidate"],now+62)
        check("normal_config_commit",active(c,o.CONFIGS["candidate"],now+62))
        check("dual_signed_prepare_commit_sequence",phases(c)==["HEARTBEAT","PREPARE","COMMIT"])
        reject("unschematized_secret_field_denied",lambda:o.validate_event(dict(o.event(1,"PREPARE",o.CONFIGS["baseline"],now),secret="synthetic")))
        reject("unknown_configuration_digest_denied",lambda:o.event(1,"COMMIT","a"*64,now))
        reject("bool_generation_denied",lambda:o.event(True,"COMMIT",o.CONFIGS["baseline"],now))
        cp=c.audit.export(public_export,c.read()["checkpoint"])
        trust=b.sha((public_export/"trust.json").read_bytes())
        r=o.verify_export(public_export,trust,cp)
        check("public_only_signed_checkpoint_verification",r["signed_records"]==6 and r["events"]==3)
        check("public_export_contains_no_private_key",not any(p.name=="key.pem" for p in public_export.rglob("*")))
        reject("wrong_external_checkpoint_pin_denied",lambda:o.verify_export(public_export,trust,o.ZERO))
        reject("wrong_external_trust_pin_denied",lambda:o.verify_export(public_export,o.ZERO,cp))
        # Mutate the exported public copy, then restore each exact original.
        log=public_export/"sink-a"/"events.jsonl";original=log.read_bytes()
        rows=original.splitlines(keepends=True)
        row=json.loads(rows[-1]);row["signature"]="0"*128
        row["sha256"]=b.sha(b.canonical({k:v for k,v in row.items() if k!="sha256"}))
        log.write_bytes(b"".join(rows[:-1])+b.encoded(row))
        reject("rehashed_forged_record_signature_denied",lambda:o.verify_export(public_export,trust,cp))
        log.write_bytes(original[:-1])
        reject("partial_record_denied",lambda:o.verify_export(public_export,trust,cp))
        log.write_bytes(b"".join(rows[:-1]))
        reject("truncated_sink_denied",lambda:o.verify_export(public_export,trust,cp))
        log.write_bytes(original)
        public=public_export/"sink-a"/"public.pem";public_original=public.read_bytes()
        public.write_bytes((public_export/"sink-b"/"public.pem").read_bytes())
        reject("substituted_public_key_denied",lambda:o.verify_export(public_export,trust,cp))
        public.write_bytes(public_original)
        check("verified_export_restored_exactly",o.verify_export(public_export,trust,cp)["events"]==3)
        # Replay an old witness and both log prefixes. Journal's externalized
        # checkpoint pin still detects the rollback.
        q=o.Controller.create(root/"replay",now)
        saved={n:(q.root/n/"events.jsonl").read_bytes() for n in o.SINKS}
        witness=q.root/"witness"/"checkpoint.json";old=witness.read_bytes()
        q.apply(o.CONFIGS["candidate"],now+1)
        for n,raw in saved.items():(q.root/n/"events.jsonl").write_bytes(raw)
        witness.write_bytes(old)
        check("two_sink_and_witness_rollback_detected",not q.monitor(now+1)["fixture_admission"])
        check("monitor_reports_audit_integrity_alarm",q.monitor(now+1)["reason"]=="AUDIT_INTEGRITY_OR_UNAVAILABLE")
        # Isolate the config-tamper check on a healthy signed checkpoint.
        q=o.Controller.create(root/"config-tamper",now);q.write_config(0,o.CONFIGS["candidate"])
        check("config_change_without_audit_denied",q.monitor(now)["reason"]=="CONFIG_INTEGRITY" and not q.monitor(now)["fixture_admission"])
        q.path.write_bytes(b"[]\n")
        check("malformed_journal_fail_closed",q.monitor(now)["reason"]=="JOURNAL_OR_LOCK_UNAVAILABLE" and not q.monitor(now)["fixture_admission"])
        for stage in ("after_lock","after_prepare","after_stage","after_decision","after_commit"):
            q=o.Controller.create(root/stage,now)
            abrupt(q.root,now+1,stage)
            check(stage+"_process_exit_durable_lock",q.read()["mode"]=="LOCKED" and not q.monitor(now+1)["fixture_admission"])
            outcome=q.recover()
            committed=stage in ("after_decision","after_commit")
            expected="COMMITTED" if committed else "ROLLED_BACK"
            config=o.CONFIGS["candidate" if committed else "baseline"]
            check(stage+"_deterministic_recovery",outcome==expected and active(q,config,now+1))
            check(stage+"_two_events_no_duplicate",phases(q)==["PREPARE","COMMIT" if committed else "ABORT"])
            reject(stage+"_second_recovery_denied",q.recover)
        q=o.Controller.create(root/"abort-crash",now)
        abrupt(q.root,now+1,"after_stage");abrupt(q.root,now+1,"after_abort")
        check("abort_checkpoint_before_ack_locked",not q.monitor(now+1)["fixture_admission"])
        check("abort_checkpoint_recovery_idempotent",q.recover()=="ROLLED_BACK" and phases(q)==["PREPARE","ABORT"])
        for label,where,fault in (("enospc","prepare","enospc"),("blocking","prepare","timeout-before"),
                                  ("response_lost","commit","timeout-after")):
            q=o.Controller.create(root/label,now)
            try:q.apply(o.CONFIGS["candidate"],now+1,sink_fault=(where,"sink-b",fault))
            except RuntimeError as exc:
                check(label+"_actual_sink_failure",("ENOSPC" if fault=="enospc" else "timeout") in str(exc))
            else:raise ValueError("sink fault not observed")
            check(label+"_locked_no_admission",not q.monitor(now+1)["fixture_admission"])
            logs=q.audit.logs()
            if where=="prepare":
                check(label+"_no_candidate_mutation",q.config_matches(0,o.CONFIGS["baseline"]))
                check(label+"_one_sink_prepare_durable",len(logs["sink-a"])==1 and len(logs["sink-b"])==0)
                check(label+"_reconciled_abort",q.recover()=="ROLLED_BACK" and phases(q)==["PREPARE","ABORT"])
            else:
                check(label+"_both_commit_records_durable",all(len(rows)==2 and rows[-1]["event"]["phase"]=="COMMIT" for rows in logs.values()))
                check(label+"_candidate_not_visible_while_locked",q.config_matches(1,o.CONFIGS["candidate"]) and not q.monitor(now+1)["fixture_admission"])
                check(label+"_reconciled_commit_once",q.recover()=="COMMITTED" and phases(q)==["PREPARE","COMMIT"])
            check(label+"_post_recovery_healthy",q.monitor(now+1)["fixture_admission"])
    return b.seal({"classification":"PHASE21B_SIGNED_DUAL_AUDIT_SYNTHETIC_RECOVERY_FIXTURE_ONLY",
        "candidate_commit":commit,"source_sha256":b.sha(Path(o.__file__).read_bytes()),"qualification_source_sha256":b.sha(Path(__file__).read_bytes()),
        "case_count":len(cases),"cases":cases,"actual_signed_sink_processes":2,"actual_ed25519_witness":True,
        "actual_abrupt_exit_trials":7,"actual_enospc_injection":True,"actual_blocking_sink_timeout":True,
        "actual_lost_ack_after_fsync":True,"public_checkpoint_sha256":cp,"public_trust_sha256":trust,
        "same_os_uid_and_filesystem":True,"physical_audit_independence":"NOT_ESTABLISHED",
        "actual_openbao_response_commit_ambiguity":"NOT_TESTED","actual_application_rollback":"NOT_TESTED",
        "persistent_monitor_deployed":False,**b.AUTHORITY})

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--commit",required=True)
    p.add_argument("--output",type=Path,required=True);p.add_argument("--public-export",type=Path,required=True)
    a=p.parse_args();o.require(not a.output.exists() and not a.public_export.exists(),"fresh outputs required")
    r=qualify(a.commit,a.public_export);b.write_new(a.output,b.encoded(r));print(b.canonical(r).decode())

if __name__=="__main__":main()
