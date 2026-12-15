"""Read-only historical custody and prospective protocol handoff; no admission."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from deployment.original_ledger_review import compare_originals
from deployment.protocol_review import inspect,load
from quantedge.custody_verify import verify_bundle
from quantedge.experiment_registry import digest
from quantedge.prospective_design import candidate
from quantedge.prospective_execution import contract
from .r7_advisory_scope_review import require

ZIP_SHA="c144d79b2b03647cbf8576aa51b1b474385e2a3d07fe0d988ff378b5841a86e6"
INDEX_SHA="930043f512f0e7a764d3b8388d9a604ccf1f1e774e4b26a11f613c5bd8f994b5"
RECON_SHA="145a55fca35f3355bfa00133ae7a4a29a5c7c252e0fcaacd65375c27663e9d67"
SIZES={"15636254158.zip":30518,"15636671373.zip":72526,"15637271891.zip":1307394,
       "artifact-review.json":2097,"bundle-index.json":1298,"research-artifacts-v1.json":749,
       "research-program-v1.json":1344,"workflow-inventory-v1.json":21691,
       "workflow-reconciliation.json":1345}
REFERENCES={
    "candidate.identity":("independent protocol reviewer","Approve one named fixed candidate before evaluation."),
    "candidate.spec_sha256":("independent protocol reviewer","Approve exact candidate specification and causal timing."),
    "data.development":("data custodian and protocol reviewer","Declare prior exposure and development window; no reserved-period overlap."),
    "data.evaluation":("data custodian and protocol reviewer","Certify a disjoint unseen evaluation window before execution."),
    "data.manifest_sha256":("data custodian","Commit exact source inventory, checksums and availability metadata without releasing values."),
    "data.unseen_data_attestation_sha256":("independent data reviewer","Attest prior exposure inventory and unseen status, including limitations."),
    "implementation_commit":("independent implementation reviewer","Bind reviewed future execution implementation; fixture code is not a backtest engine."),
    "evidence.historical_reconciliation_sha256":("independent historical reviewer","Account for original ledgers and missing local/remote historical records; no inferred independent trial count."),
    "evidence.independent_protocol_review_sha256":("independent protocol reviewer","Resolve estimand, execution, cost and statistical assumptions and sign exact protocol."),
    "evidence.independent_budget_authority_sha256":("independent budget authority","Approve exact lifetime attempt ceiling and prespecified comparison family."),
    "evidence.independent_holdout_custody_sha256":("independent holdout custodian and reviewer","Bind sealed manifest, access history and independent signed checkpoint; no release."),
    "evidence.security_disposition_sha256":("independent security reviewer","Resolve D1-D3 security and provenance gates on exact candidate.")
}

def extract_archive(raw,destination):
    require(len(raw)==1416572 and hashlib.sha256(raw).hexdigest()==ZIP_SHA,"original ZIP pin mismatch")
    with ZipFile(io.BytesIO(raw)) as z:
        members=z.infolist()
        require(len(members)==len(SIZES) and {m.filename for m in members}==set(SIZES),
                "original custody archive inventory mismatch")
        for m in members:
            mode=(m.external_attr>>16)&0xffff
            require(not m.is_dir() and not stat.S_ISLNK(mode) and m.file_size==SIZES[m.filename],
                    "unexpected custody member")
            with z.open(m) as source:
                content=source.read(m.file_size+1)
            require(len(content)==m.file_size,"truncated custody member")
            with (destination/m.filename).open("xb") as f: f.write(content)

def historical_summary(verified,reconciled):
    require(verified["status"]=="OFFLINE_CUSTODY_VERIFICATION_ONLY"
            and verified["index_sha256"]==INDEX_SHA and verified["verified_files"]==8
            and verified["verified_original_attempts"]==118
            and verified["explicit_logged_evaluation_executions"]==706
            and verified["external_authenticity"]=="UNVERIFIED"
            and verified["promotion"]=="BLOCKED","original custody mismatch")
    require(reconciled["sha256"]==RECON_SHA
            and digest({k:v for k,v in reconciled.items() if k!="sha256"})==RECON_SHA
            and reconciled["classification"]=="ORIGINAL_LEDGER_RECONCILIATION_ONLY"
            and reconciled["bundle_index_sha256"]==INDEX_SHA
            and reconciled["historical_completeness"]=="INCOMPLETE"
            and reconciled["independent_custody"]=="NOT_ESTABLISHED"
            and reconciled["new_attempts_authorized"]==0
            and reconciled["holdout_release_authorized"] is False
            and reconciled["promotion"]=="BLOCKED","original ledger reconciliation mismatch")
    r=reconciled["ledger_reconciliation"]
    require((r["ledger_attempt_occurrences"],r["unique_ledger_bytes"],r["distinct_campaign_ids"],
             r["divergent_campaign_ids"])==(118,3,5,0)
            and r["effective_independent_trials"] is None,"historical count mismatch")
    return {"original_archive_sha256":ZIP_SHA,"original_index_sha256":INDEX_SHA,
            "original_reconciliation_sha256":RECON_SHA,"verified_files":8,"original_ledger_attempts":118,
            "explicit_logged_evaluations":706,"unique_original_ledgers":3,"distinct_campaign_ids":5,
            "historical_completeness":"INCOMPLETE","effective_independent_trials":None,
            "independent_custody":"NOT_ESTABLISHED"}

def protocol_packet(protocol,design,execution):
    reviewed=inspect(protocol)
    require(set(reviewed["missing_references"])==set(REFERENCES)
            and reviewed["references_authenticated"] is False
            and reviewed["new_attempts_authorized"]==0
            and reviewed["holdout_release_authorized"] is False,"draft approval boundary changed")
    require(design["candidate_approved"] is False and design["execution_authorized"] is False
            and design["development_window"] is None and design["evaluation_window"] is None
            and design["sha256"]==digest({k:v for k,v in design.items() if k!="sha256"})
            and execution["candidate_sha256"]==design["sha256"]
            and execution["scope"]=="PER_ASSET_RESEARCH_DESIGN_NOT_COMBINED_PORTFOLIO"
            and execution["execution_authorized"] is False
            and execution["sha256"]==digest({k:v for k,v in execution.items() if k!="sha256"}),
            "unapproved candidate or execution linkage mismatch")
    return {"classification":"UNAPPROVED_PROTOCOL_REVIEW_PACKET_ONLY",
            "protocol_sha256":reviewed["protocol_sha256"],"candidate_proposal":design,
            "execution_contract_sha256":execution["sha256"],
            "proposed_evaluation_slots":reviewed["proposed_evaluation_slots"],
            "proposed_comparison_slots":reviewed["proposed_comparison_slots"],
            "reference_requests":[{"reference":n,"responsible_role":REFERENCES[n][0],
                                  "required_evidence":REFERENCES[n][1],"status":"MISSING"}
                                 for n in reviewed["missing_references"]],
            "review_issue":{"protocol_unit":protocol["analysis_plan"]["unit"],
                           "execution_scope":execution["scope"],
                           "required_resolution":"Confirm per-asset normalized return estimand versus combined portfolio wording before approval."},
            "references_authenticated":False,"confirmatory_inference":False}

def run(archive,trusted,protocol,out):
    require(archive.is_file() and not archive.is_symlink() and archive.stat().st_size==1416572,
            "exact original ZIP required")
    with TemporaryDirectory() as tmp:
        bundle=Path(tmp)
        extract_archive(archive.read_bytes(),bundle)
        verified=verify_bundle(bundle,trusted)
        rec=compare_originals(bundle,trusted)
        historical=historical_summary(verified,rec)
    result={"classification":"HISTORICAL_CUSTODY_AND_PROTOCOL_HANDOFF_ONLY",
            "status":"ORIGINAL_EVIDENCE_RECONCILED_EXTERNAL_APPROVAL_REQUIRED",
            "history":historical,"protocol":protocol_packet(load(protocol),candidate(),contract()),
            "holdout_contents_accessed":False,"new_attempts_authorized":0,"economic_evaluations":0,
            "model_calls":0,"actual_api_spend":0,"real_orders":0,"holdout_release_authorized":False,
            "research_admission":False,"production_admission":False,"release_authorized":False,
            "promotion":"BLOCKED"}
    with out.open("x") as f: json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps({k:v for k,v in result.items() if k!="protocol"},sort_keys=True))
    print("Missing protocol references:",len(result["protocol"]["reference_requests"]))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("archive","trusted","protocol","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    run(a.archive,a.trusted,a.protocol,a.output)
