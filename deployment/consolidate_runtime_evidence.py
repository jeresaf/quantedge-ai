"""Consolidate one comparative run. Never grant release or research authority."""
import hashlib
import json
import re
import sys
from pathlib import Path

PATHS={
    "baseline":"baseline/security-decision.json",
    "bookworm":"candidate/security-decision.json",
    "alpine":"alpine/security-decision.json",
    "combined":"alpine/combined-security.json",
    "remediation":"alpine/remediation-review.json",
    "applicability":"alpine/applicability-review.json",
    "scratch":"scratch/experiment.json",
    "inherited":"scratch/inherited-source-security.json",
    "scan":"scratch/scan-review.json",
    "components":"scratch/component-review.json",
    "native":"scratch/native-review.json",
    "headless":"scratch/headless-review.json",
    "loader":"scratch/loader-review.json",
    "integrity":"scratch/integrity-review.json",
    "deterministic":"scratch/deterministic/result.json",
    "workload":"scratch/workload/review.json",
    "custody":"scratch/custody/review.json",
    "migration":"migration/review.json",
    "fencing":"fencing/review.json",
    "races":"claim-races/review.json",
    "stdlib":"stdlib-usage-review.json",
}
def require(condition,message):
    if not condition:
        raise ValueError(message)

def assess(rows,commit):
    require(bool(re.fullmatch("[0-9a-f]{40}",commit)),"invalid commit")
    require(set(rows)==set(PATHS),"incomplete evidence")
    for key,row in rows.items():
        if "source_commit" in row:
            require(row["source_commit"]==commit,"commit mismatch: "+key)
        require(row.get("release_authorized") is not True and row.get("production_admission") is not True,
                "unexpected authorization: "+key)
    base=rows["baseline"]["image_id"]
    alpine=rows["alpine"]["image_id"]
    scratch=rows["scratch"]["image_id"]
    for image in (base,alpine,scratch,rows["bookworm"]["image_id"]):
        require(isinstance(image,str) and bool(re.fullmatch("sha256:[0-9a-f]{64}",image)),"invalid image")
    for key in ("combined","remediation","applicability"):
        require(rows[key]["image_id"]==alpine and rows[key]["source_commit"]==commit,"Alpine identity mismatch: "+key)
    require(rows["inherited"]==rows["combined"],"inherited security evidence differs")
    require(rows["scratch"]["source_image_id"]==alpine,"scratch lineage mismatch")
    require(rows["integrity"]["first_image_id"]==scratch and rows["integrity"]["source_image_id"]==alpine,"integrity lineage mismatch")
    require(rows["deterministic"]["source_image_id"]==alpine,"deterministic lineage mismatch")
    for key in ("workload","custody","components","native","headless","loader","stdlib"):
        require(rows[key]["image_id"]==scratch and rows[key]["source_commit"]==commit,"scratch identity mismatch: "+key)
    for key in ("migration","fencing","races"):
        require(rows[key]["baseline_image_id"]==base and rows[key]["scratch_image_id"]==scratch
                and rows[key]["source_commit"]==commit,"migration identity mismatch: "+key)
    require(rows["components"]["source_image_id"]==alpine and rows["components"]["security_gate"]=="BLOCKED", "component lineage or security decision mismatch")
    require(rows["native"]["source_image_id"]==alpine and rows["native"]["security_gate"]=="BLOCKED", "native lineage or security decision mismatch")
    require(rows["headless"]["source_image_id"]==alpine and rows["headless"]["security_gate"]=="BLOCKED", "headless lineage or security decision mismatch")
    require(rows["loader"]["source_image_id"]==alpine and rows["loader"]["security_gate"]=="BLOCKED", "loader lineage or security decision mismatch")
    require(rows["stdlib"]["source_image_id"]==alpine and rows["stdlib"]["security_gate"]=="BLOCKED", "stdlib lineage or security decision mismatch")
    require(rows["stdlib"]["scanner_comparison"]["scratch_occurrences"]==rows["scan"]["grype_matches"], "scratch scanner count mismatch")
    require(rows["stdlib"]["waivers"]==rows["stdlib"]["verified_not_affected"]==rows["stdlib"]["verified_fixes"]==0,"unexpected security disposition")
    require(isinstance(rows["custody"]["evidence_sha256"],str) and bool(re.fullmatch("[0-9a-f]{64}",rows["custody"]["evidence_sha256"])), "recovered payload digest missing")
    require(rows["combined"]["security_gate"]=="BLOCKED","independent security approval required")
    require(rows["scratch"]["source_blockers_inherited"] is True and rows["scan"]["source_blockers_inherited"] is True,
            "source blockers not retained")
    checks={
        "bounded_dynamic_loader":rows["loader"]["status"]=="PASS",
        "headless_dependency_candidates":rows["headless"]["status"]=="PASS",
        "signed_service":rows["scratch"]["experiment_status"]=="SIGNED_SERVICE_AND_REGRESSION_PASSED_SECURITY_UNVERIFIED",
        "filesystem_integrity":rows["integrity"]["status"]=="FILESYSTEM_COMPARISON_PASSED",
        "same_source_determinism":rows["deterministic"]["status"]=="PAYLOAD_REPRODUCIBLE",
        "workload":rows["workload"]["status"]=="PASS",
        "encrypted_loss_recovery":rows["custody"]["status"]=="PASS",
        "sequential_migration":rows["migration"]["status"]=="PASS",
        "interrupted_claim_fencing":rows["fencing"]["status"]=="PASS",
        "synchronized_claim_races":rows["races"]["status"]=="PASS",
    }
    return {"classification":"COMPARATIVE_QUALIFICATION_CONSOLIDATION_ONLY",
            "source_commit":commit,"baseline_image_id":base,"alpine_image_id":alpine,"scratch_image_id":scratch,
            "operational_checks":checks,
            "operational_status":"PASS" if all(checks.values()) else "REQUIRES_REVIEW",
            "trivy_counts":{k:rows[k]["counts"] for k in ("baseline","bookworm","alpine")},
            "combined_alpine_findings":rows["combined"]["finding_count"],
            "blocking_occurrences":rows["combined"]["blocking_occurrences"],
            "blocking_ids":rows["combined"]["distinct_blocking_ids"],
            "verified_fixes":rows["remediation"]["verified_fixes"],
            "verified_not_affected":rows["applicability"]["verified_not_affected"],
            "scratch_files_accounted":rows["components"]["files_accounted"],
            "scratch_unattributed_native_count":rows["components"]["unattributed_native_count"],
            "scratch_native_count":rows["native"]["native_count"],
            "scratch_native_missing_name_matches":len(rows["native"]["missing_name_matches"]),
            "scratch_native_missing_interpreters":len(rows["native"]["missing_interpreters"]),
            "scratch_loader_extension_count":rows["loader"]["extension_count"],
            "scratch_loader_executable_count":rows["loader"]["executable_count"],
            "scratch_grype_matches":rows["scan"]["grype_matches"],
            "scratch_scanner_coverage":rows["scan"]["coverage"],
            "stdlib_source_file_count":rows["stdlib"]["source_audit"]["source_file_count"],
            "scratch_shared_scanner_occurrences":rows["stdlib"]["scanner_comparison"]["shared_identity_occurrences"],
            "recovered_payload_sha256":rows["custody"]["evidence_sha256"],
            "independent_physical_host_recovery":"UNVERIFIED",
            "independent_security_approval":"REQUIRED",
            "security_gate":"BLOCKED","release_authorized":False,"production_admission":False,
            "research_admission":False,"real_orders":0}

def verify_review_files(root,rows):
    """Verify the retained review inputs; authenticity still requires independent review."""
    stdlib=rows["stdlib"]
    names={"alpine/grype.json","scratch/grype.json","alpine/build-evidence.json",
           "scratch/experiment.json","scratch/scan-review.json"}
    require(set(stdlib["evidence_sha256"])==names,"unexpected stdlib evidence inventory")
    for name,digest in stdlib["evidence_sha256"].items():
        require(hashlib.sha256((root/name).read_bytes()).hexdigest()==digest,"stdlib evidence hash mismatch: "+name)
    custody=rows["custody"]
    required={"loss-recovery.json","encrypted-tests.log","tool-sha256.txt","build.go.mod",
              "build.go.sum","build-modules.txt","age-build.txt","age-keygen-build.txt"}
    require(set(custody["artifact_sha256"])==required,"unexpected custody evidence inventory")
    for name,digest in custody["artifact_sha256"].items():
        require(hashlib.sha256((root/"scratch/custody"/name).read_bytes()).hexdigest()==digest,"custody artifact hash mismatch: "+name)
    original=json.loads((root/"scratch/custody/loss-recovery.json").read_text())
    require(original["evidence_sha256"]==custody["evidence_sha256"],"recovered payload digest mismatch")

def main(root,commit):
    root=Path(root)
    raw={k:(root/p).read_bytes() for k,p in PATHS.items()}
    rows={k:json.loads(v) for k,v in raw.items()}
    result=assess(rows,commit)
    verify_review_files(root,rows)
    result["evidence_sha256"]={PATHS[k]:hashlib.sha256(v).hexdigest() for k,v in raw.items()}
    (root/"qualification-summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
    if result["operational_status"]!="PASS":
        raise SystemExit(1)

if __name__=="__main__":
    main(*sys.argv[1:])
