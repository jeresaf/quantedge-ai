"""Consolidate Phase 21B engineering fixtures; never grant operational admission."""
import argparse
from pathlib import Path

from deployment import phase21_review as history
from deployment import phase21b_boundary as b
from deployment import phase21b_host_fixture as host
from deployment import phase21b_renewal as renewal
from deployment import phase21b_operations as audit
from deployment import phase21b_operations_qualification as operations

BASELINE = "a7965e88dbc39419cb53df57e5fa3f8def82da52"
CI_RUNS = (50006886138,50006885803,50006885773,50006885919,50006885822,
           50006885845,50006885984,50006885834,50006885979,50006885878,
           50006885888,50006885879,50006885874,50006885861,50006885771,
           50006885871,50006885909,50006886018,50006885775)
MODULES = (history,b,host,renewal,audit,operations)
SOURCE_NAMES = tuple(sorted(["deployment/"+Path(m.__file__).name for m in MODULES]
                            + ["deployment/phase21b_acceptance.py"]))
HISTORY = ("evidence.zip","preflight-312.zip","preflight-313.zip")
PROBES = frozenset("new_ipv4_tcp new_ipv6_tcp new_ipv4_udp new_unix new_raw socketpair filesystem_open descriptor_dup direct_tcp_connect direct_tcp_bind udp_dns_send sendmsg_denied".split())
CAPS = dict(ambient=0,bounding=0,effective=0,inheritable=0,permitted=0,no_new_privs=True)
PUBLIC_FILES = ("trust.json","pinned-checkpoint.json","sink-a/public.pem","sink-a/events.jsonl",
                "sink-b/public.pem","sink-b/events.jsonl","witness/public.pem","witness/checkpoint.json")
GAPS = {
    "B7-01": ("Owner-confirmed host topology, installed role/secret inventory and provider credential/billing custody","OWNER_DECISION_REQUIRED"),
    "B7-02": ("Actual disposable systemd distinct-UID and isolated nftables qualification","NOT_EXECUTED"),
    "B7-03": ("Integrated application, mTLS broker, independently rehashed OpenBao binary, enforced DNS/TLS egress and broker compromise containment","NOT_EXECUTED"),
    "B7-04": ("Independent CA custody, unattended scheduler, live CRL distribution and distinct-UID reload","NOT_EXECUTED"),
    "B7-05": ("Actual OpenBao bearer revocation and provider-side revocation","NOT_EXECUTED"),
    "B7-06": ("Independent audit storage, trust custody, deployed monitor and cross-host outage","NOT_EXECUTED"),
    "B7-07": ("Real application rollback, OpenBao response-only commit ambiguity and restart recovery","NOT_EXECUTED"),
    "B7-08": ("Named administrator certificate binding, phishing-resistant MFA, rate limits, root recovery quorum, independent dual-human approval and D7/D8/D9 signed review","BLOCKED"),
}

def exact(actual, expected):
    b.require(type(actual) is dict,"object expected")
    for k,v in expected.items():
        b.require(k in actual and b.canonical(actual[k])==b.canonical(v),"mismatch: "+k)

def schema(actual, expected):
    exact(actual,expected)
    b.require(set(actual)==set(expected),"unexpected fields")

def sealed(report, expected):
    schema(report,b.seal(expected))

def read_json(path):
    return audit.json_strict(audit.regular(path,b.LIMIT))

def source_receipt(commit):
    """Local source hashes; callers must independently authenticate the commit."""
    b.candidate(commit)
    src=Path(__file__).resolve().parent.parent
    return {"candidate_commit":commit,"files":{n:b.sha(audit.regular(src/n,b.LIMIT)) for n in SOURCE_NAMES}}

def verify_source(path,commit,pin):
    raw=audit.regular(path,b.LIMIT)
    b.require(audit.hexval(pin) and b.sha(raw)==pin,"source receipt pin mismatch")
    schema(audit.json_strict(raw),source_receipt(commit))
    return audit.json_strict(raw)

def inventory(commit):
    return set(["source-receipt.json","historical-review.json","proposal.json","kernel.json","renewal.json",
                "operations.json","public-verification.json","host-preflight.json"]
               + ["history/"+n for n in HISTORY]
               + ["proposal/"+n for n in (*b.documents(commit),"SHA256SUMS")]
               + ["public-audit/"+n for n in PUBLIC_FILES])

def manifest(root,commit,has_manifest):
    """Exact, bounded tree; reject all links, unknown files and empty directories."""
    root=Path(root)
    b.require(root.is_dir() and not root.is_symlink(),"unsafe evidence root")
    names=inventory(commit)
    expected=names|({"SHA256SUMS"} if has_manifest else set())
    directories={str(p) for n in expected for p in Path(n).parents if str(p)!="."}
    seen=set(); dirs=set()
    for p in root.rglob("*"):
        name=p.relative_to(root).as_posix()
        b.require(not p.is_symlink(),"symlink rejected: "+name)
        if p.is_dir():
            b.require(name in directories,"unknown directory: "+name);dirs.add(name)
        else:
            b.require(name in expected and p.is_file(),"unexpected file: "+name);seen.add(name)
    b.require(seen==expected and dirs==directories,"incomplete evidence inventory")
    return b.expected_manifest({n:audit.regular(root/n,2*1024*1024) for n in names})

def kernel_expected(report,commit,source):
    expected_workers={}
    for role in b.ROLES:
        expected_workers[role]={"role":role,"effective_uid":0,"denials":dict.fromkeys(PROBES,"EPERM"),
                                "exchanged_with":sorted(b.neighbors(role)),"seccomp_default":"EPERM","capabilities":CAPS}
    sealed(report,{"classification":"PHASE21B_LOOPBACK_SOCKET_CAPABILITY_FIXTURE_ONLY","candidate_commit":commit,
        "namespace":{"new_network_namespace":True,"interfaces":["lo"],"host_network_touched":False,
                     "namespace_uid":0,"ipv4_default_route":False},
        "source_sha256":source["files"]["deployment/phase21b_boundary.py"],
        "configured_edges":7,"successful_bidirectional_exchanges":7,"role_processes":9,"kernel_denial_probes":108,
        "workers":expected_workers,"distinct_os_uid_tested":False,"systemd_units_applied":False,"nftables_applied":False,
        "host_firewall_qualified":False,"external_network_tested":False,"mtls_tested_in_this_fixture":False,
        "production_host_isolation":"NOT_ESTABLISHED","fixture_connection_supervisor_trusted":True,"provider_endpoint":None,
        **b.AUTHORITY})

def renewal_expected(report,commit):
    sealed(report,{"classification":"PHASE21B_AUTOMATED_OFFLINE_RENEWAL_FIXTURE_ONLY","candidate_commit":commit,
        "case_count":37,"cases":RENEWAL_CASES,"actual_openssl_issuance":True,"signed_crl_validation":True,
        "fixture_clock_injected":True,"synthetic_lease_only":True,"persistent_scheduler_deployed":False,
        "actual_openbao_bearer_rotation":False,"provider_side_revocation":"NOT_TESTED","distinct_uid_reload":"NOT_TESTED",
        "production_CA_custody":"NOT_ESTABLISHED",**b.AUTHORITY})

def operations_expected(report,commit,source,trust_pin,checkpoint_pin):
    sealed(report,{"classification":"PHASE21B_SIGNED_DUAL_AUDIT_SYNTHETIC_RECOVERY_FIXTURE_ONLY",
        "candidate_commit":commit,"source_sha256":source["files"]["deployment/phase21b_operations.py"],
        "qualification_source_sha256":source["files"]["deployment/phase21b_operations_qualification.py"],
        "case_count":63,"cases":OPERATIONS_CASES,"actual_signed_sink_processes":2,"actual_ed25519_witness":True,
        "actual_abrupt_exit_trials":7,"actual_enospc_injection":True,"actual_blocking_sink_timeout":True,
        "actual_lost_ack_after_fsync":True,"public_checkpoint_sha256":checkpoint_pin,"public_trust_sha256":trust_pin,
        "same_os_uid_and_filesystem":True,"physical_audit_independence":"NOT_ESTABLISHED",
        "actual_openbao_response_commit_ambiguity":"NOT_TESTED","actual_application_rollback":"NOT_TESTED",
        "persistent_monitor_deployed":False,**b.AUTHORITY})

def preflight_expected(report):
    exact(report,{"classification":"PHASE21B_HOST_FIXTURE_PREFLIGHT_ONLY","configuration_applied":False,
                  "host_firewall_applied":False,**b.AUTHORITY})
    b.require(set(report)==set(b.AUTHORITY)|{"classification","effective_uid","systemd_pid1","tools","numeric_id_collisions","ready","configuration_applied","host_firewall_applied"},"preflight fields")
    uid=report["effective_uid"]; systemd=report["systemd_pid1"]; tools=report["tools"]; collisions=report["numeric_id_collisions"]
    b.require(type(uid) is int and uid>=0 and type(systemd) is bool and type(collisions) is list,"preflight types")
    b.require(type(tools) is dict and set(tools)=={"systemd-run","systemctl","nft","setpriv","git"} and
              all(v is None or (type(v) is str and v.startswith("/")) for v in tools.values()),"preflight tools")
    for row in collisions:
        b.require(type(row) is dict and set(row)=={"role","numeric_id","kind"} and row["role"] in b.ROLES
                  and type(row["numeric_id"]) is int and row["numeric_id"]==b.ROLES[row["role"]]
                  and row["kind"] in ("uid","gid"),"preflight collision")
    exact(report,{"ready":uid==0 and systemd and all(tools.values()) and not collisions})

def verify(root,commit,manifest_pin,source_pin,trust_pin,checkpoint_pin):
    root=Path(root);b.candidate(commit)
    expected=manifest(root,commit,True)
    b.require(audit.hexval(manifest_pin) and b.sha(expected)==manifest_pin and
              audit.regular(root/"SHA256SUMS",b.LIMIT)==expected,"evidence manifest pin mismatch")
    source=verify_source(root/"source-receipt.json",commit,source_pin)
    historical=history.pinned_review(*(root/"history"/n for n in HISTORY))
    schema(read_json(root/"historical-review.json"),historical)
    proposal=b.verify(root/"proposal",commit,b.sha(audit.regular(root/"proposal"/"SHA256SUMS",b.LIMIT)))
    schema(read_json(root/"proposal.json"),proposal)
    kernel_expected(read_json(root/"kernel.json"),commit,source)
    renewal_expected(read_json(root/"renewal.json"),commit)
    operations_expected(read_json(root/"operations.json"),commit,source,trust_pin,checkpoint_pin)
    public=audit.verify_export(root/"public-audit",trust_pin,checkpoint_pin)
    schema(read_json(root/"public-verification.json"),public)
    exact(public,{"signed_records":6,"events":3,**b.AUTHORITY})
    preflight=read_json(root/"host-preflight.json");preflight_expected(preflight)
    return b.seal({"classification":"PHASE21B_CONSOLIDATED_ENGINEERING_FIXTURE_EVIDENCE_ONLY",
        "candidate_commit":commit,"fixture_evidence":"PASS","operational_acceptance":"BLOCKED",
        "historical_phase21a":historical["fixture"],"historical_preflight":historical["preflight"],"historical_production_gaps":historical["production_gaps"],
        "qualified_prior_ci":{"commit":BASELINE,"successful_run_ids":list(CI_RUNS),"candidate_ci_verified":False,
                              "independently_signed":False},
        "current_candidate":{"proposal_files":12,"proposed_allows":7,"proposed_denials":65,"kernel_denials":108,
                             "loopback_pairs":7,"roles":9,"renewal_cases":37,"audit_recovery_cases":63,
                             "abrupt_exits":7,"signed_public_records":6,"vm_preflight_ready":preflight["ready"],
                             "vm_qualification":"NOT_EXECUTED"},
        "pins":{"manifest_sha256":manifest_pin,"source_sha256":source_pin,"trust_sha256":trust_pin,"checkpoint_sha256":checkpoint_pin},
        "evidence_authentication":"PINNED_INTEGRITY_AND_FIXTURE_SIGNATURES_ONLY_NOT_INDEPENDENT_EXECUTION_ATTESTATION",
        "gaps":[{"id":k,"requirement":v[0],"status":v[1]} for k,v in GAPS.items()],**b.AUTHORITY})

def collect(root,commit,source_path,source_pin,historical_dir):
    root=Path(root);historical_dir=Path(historical_dir)
    verify_source(source_path,commit,source_pin)
    root.mkdir(mode=0o700)
    def write(name,value): b.write_new(root/name,b.encoded(value))
    b.write_new(root/"source-receipt.json",audit.regular(source_path,b.LIMIT))
    (root/"history").mkdir(mode=0o700)
    for n in HISTORY:
        b.write_new(root/"history"/n,audit.regular(historical_dir/n,2*1024*1024))
    write("historical-review.json",history.pinned_review(*(root/"history"/n for n in HISTORY)))
    write("proposal.json",b.prepare(root/"proposal",commit))
    write("kernel.json",b.qualify(commit))
    write("renewal.json",renewal.qualify(commit))
    op=operations.qualify(commit,root/"public-audit");write("operations.json",op)
    trust,checkpoint=op["public_trust_sha256"],op["public_checkpoint_sha256"]
    write("public-verification.json",audit.verify_export(root/"public-audit",trust,checkpoint))
    write("host-preflight.json",host.preflight())
    raw=manifest(root,commit,False);b.write_new(root/"SHA256SUMS",raw)
    return verify(root,commit,b.sha(raw),source_pin,trust,checkpoint)

def main():
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest="action",required=True)
    for action in ("collect","verify"):
        p=sub.add_parser(action);p.add_argument("root",type=Path);p.add_argument("--commit",required=True)
        p.add_argument("--source-pin",required=True);p.add_argument("--output",type=Path,required=True)
        if action=="collect":
            p.add_argument("--source-receipt",type=Path,required=True);p.add_argument("--historical-dir",type=Path,required=True)
        else:
            for pin in ("manifest","trust","checkpoint"):p.add_argument("--"+pin+"-pin",required=True)
    sub.add_parser("admit")
    a=ap.parse_args()
    if a.action=="admit":ap.exit(3,"DENIED: operational admission requires independent qualification and review\n")
    b.require(not a.output.exists() and not a.output.is_symlink(),"fresh output required")
    b.require(not a.output.resolve().is_relative_to(a.root.resolve()),"report must be outside evidence root")
    if a.action=="collect": result=collect(a.root,a.commit,a.source_receipt,a.source_pin,a.historical_dir)
    else:result=verify(a.root,a.commit,a.manifest_pin,a.source_pin,a.trust_pin,a.checkpoint_pin)
    b.write_new(a.output,b.encoded(result));print(b.canonical(result).decode(),flush=True)

RENEWAL_CASES = [
    "initial_pinned_certificate_and_lease_allowed",
    "wrong_lease_denied",
    "wrong_role_denied",
    "before_threshold_no_credential_rotation",
    "clock_rollback_denied",
    "scheduled_crl_refresh_no_leaf_rotation",
    "unaffected_gateway_still_admitted",
    "actual_stale_crl_denied",
    "stale_current_crl_fail_closed",
    "automatic_due_role_rotation",
    "replacement_pinned_certificate_and_lease_allowed",
    "retired_certificate_denied_by_signed_crl",
    "retired_lease_with_new_leaf_denied",
    "retired_certificate_with_new_lease_denied",
    "unrelated_role_survives_rotation",
    "repeat_tick_idempotent",
    "same_cn_unenrolled_leaf_has_valid_chain",
    "same_cn_unenrolled_leaf_denied",
    "tampered_crl_bytes_denied",
    "actual_expired_leaf_denied_with_fresh_crl",
    "expired_leaf_denied_at_future_clock",
    "after_lock_durable_locked",
    "after_lock_old_admission_denied",
    "after_lock_unaffected_role_fail_closed",
    "after_lock_automatic_fallback_denied",
    "after_issue_durable_locked",
    "after_issue_old_admission_denied",
    "after_issue_unaffected_role_fail_closed",
    "after_issue_automatic_fallback_denied",
    "after_revocation_durable_locked",
    "after_revocation_old_admission_denied",
    "after_revocation_unaffected_role_fail_closed",
    "after_revocation_automatic_fallback_denied",
    "before_commit_durable_locked",
    "before_commit_old_admission_denied",
    "before_commit_unaffected_role_fail_closed",
    "before_commit_automatic_fallback_denied"
]
OPERATIONS_CASES = [
    "initial_dual_checkpoint_healthy",
    "three_independent_fixture_keypairs",
    "heartbeat_staleness_denied",
    "clock_rollback_denied",
    "explicit_audited_heartbeat_restores_health",
    "normal_config_commit",
    "dual_signed_prepare_commit_sequence",
    "unschematized_secret_field_denied",
    "unknown_configuration_digest_denied",
    "bool_generation_denied",
    "public_only_signed_checkpoint_verification",
    "public_export_contains_no_private_key",
    "wrong_external_checkpoint_pin_denied",
    "wrong_external_trust_pin_denied",
    "rehashed_forged_record_signature_denied",
    "partial_record_denied",
    "truncated_sink_denied",
    "substituted_public_key_denied",
    "verified_export_restored_exactly",
    "two_sink_and_witness_rollback_detected",
    "monitor_reports_audit_integrity_alarm",
    "config_change_without_audit_denied",
    "malformed_journal_fail_closed",
    "after_lock_process_exit_durable_lock",
    "after_lock_deterministic_recovery",
    "after_lock_two_events_no_duplicate",
    "after_lock_second_recovery_denied",
    "after_prepare_process_exit_durable_lock",
    "after_prepare_deterministic_recovery",
    "after_prepare_two_events_no_duplicate",
    "after_prepare_second_recovery_denied",
    "after_stage_process_exit_durable_lock",
    "after_stage_deterministic_recovery",
    "after_stage_two_events_no_duplicate",
    "after_stage_second_recovery_denied",
    "after_decision_process_exit_durable_lock",
    "after_decision_deterministic_recovery",
    "after_decision_two_events_no_duplicate",
    "after_decision_second_recovery_denied",
    "after_commit_process_exit_durable_lock",
    "after_commit_deterministic_recovery",
    "after_commit_two_events_no_duplicate",
    "after_commit_second_recovery_denied",
    "abort_checkpoint_before_ack_locked",
    "abort_checkpoint_recovery_idempotent",
    "enospc_actual_sink_failure",
    "enospc_locked_no_admission",
    "enospc_no_candidate_mutation",
    "enospc_one_sink_prepare_durable",
    "enospc_reconciled_abort",
    "enospc_post_recovery_healthy",
    "blocking_actual_sink_failure",
    "blocking_locked_no_admission",
    "blocking_no_candidate_mutation",
    "blocking_one_sink_prepare_durable",
    "blocking_reconciled_abort",
    "blocking_post_recovery_healthy",
    "response_lost_actual_sink_failure",
    "response_lost_locked_no_admission",
    "response_lost_both_commit_records_durable",
    "response_lost_candidate_not_visible_while_locked",
    "response_lost_reconciled_commit_once",
    "response_lost_post_recovery_healthy"
]

if __name__=="__main__":main()
