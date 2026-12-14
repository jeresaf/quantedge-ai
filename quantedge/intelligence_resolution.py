"""Deterministic disagreement disposition for fixed fabricated fixture reviews.

A disposition is evidence, never admission or execution authority.
"""
import argparse
import json
from pathlib import Path

from .experiment_registry import canonical,digest
from .intelligence_messaging import verified_state
from .intelligence_portability import verify,read_checkpoint
from .intelligence_critics import verify_review

CLASSIFICATION="SYNTHETIC_DISAGREEMENT_RESOLUTION_ONLY"

def resolve(state,report,assessment):
    state=verified_state(state)
    # Reject forged critic findings, including correctly rehashed alterations.
    assessment=verify_review(state,report,assessment)
    events={e["role"]:e for e in state["events"]}
    vetoes=[e["role"] for e in state["events"] if e["status"]=="FIXTURE_VETO"]
    governance=next(f for f in assessment["findings"] if f["critic"]=="GOVERNANCE")
    integrity_failure=governance["status"]!="PASS"
    challenges=[f for f in assessment["findings"] if f["status"]=="CHALLENGE"]
    previous=digest({"classification":CLASSIFICATION,"checkpoint_sha256":state["sha256"],
                     "assessment_sha256":assessment["sha256"]})
    disagreements=[]
    for finding in challenges:
        role=finding["subject_role"]
        event=events.get(role)
        if finding["critic"]=="GOVERNANCE":
            kind="EVIDENCE_INTEGRITY_FAILURE"
        elif integrity_failure:
            kind="UNTRUSTED_SUBMITTED_EVIDENCE"
        elif event and event["status"]=="FIXTURE_VETO":
            kind="CORROBORATED_SPECIALIST_VETO"
        elif event and event["status"]=="DESIGN_ROUTED":
            kind="SUBSTANTIVE_CRITIC_OBJECTION"
        else:
            kind="UNRESOLVED_CRITIC_OBJECTION"
        body={"sequence":len(disagreements)+1,"critic":finding["critic"],
              "role":role,"route_status":event["status"] if event else None,
              "route_receipt_sha256":event["sha256"] if event else None,
              "finding_sha256":finding["sha256"],"finding_codes":finding["finding_codes"],
              "classification":kind,"previous":previous}
        previous=digest(body)
        disagreements.append(dict(body,sha256=previous))
    # Use the trusted route, not the submitted specialist's claimed veto status.
    if integrity_failure:
        disposition="BLOCKED_EVIDENCE_INTEGRITY"
        reason="GOVERNANCE_CHALLENGE"
    elif vetoes:
        disposition="BLOCKED_SPECIALIST_VETO"
        reason="RECORDED_VETO_PRECEDENCE"
    elif challenges:
        disposition="BLOCKED_CRITIC_CHALLENGE"
        reason="UNRESOLVED_SUBSTANTIVE_OBJECTION"
    elif state["status"]=="CANCELLED":
        disposition="CANCELLED"
        reason="TERMINAL_CANCELLATION"
    elif state["status"]!="DESIGN_ROUTE_COMPLETE" or assessment["status"]!="NO_FIXTURE_CHALLENGE":
        disposition="INCOMPLETE"
        reason="REQUIRED_FIXTURE_EVIDENCE_PENDING"
    else:
        disposition="FIXTURE_AGREEMENT_ONLY"
        reason="COMPLETE_REFERENCE_WITHOUT_CHALLENGES"
    result={"classification":CLASSIFICATION,"checkpoint_sha256":state["sha256"],
            "checkpoint_status":state["status"],"submitted_report_sha256":assessment["submitted_report_sha256"],
            "assessment_sha256":assessment["sha256"],"disposition":disposition,"reason":reason,
            "recorded_veto_roles":vetoes,"cancellation_preserved":state["status"]=="CANCELLED",
            "integrity_failure":integrity_failure,"disagreements":disagreements,"head":previous,
            "review_required":disposition.startswith("BLOCKED_"),
            "override_authorized":False,"retry_authorized":False,
            "model_calls":0,"economic_evaluations":0,"real_orders":0,
            "holdout_accessed":False,"research_admission":False,"production_admission":False,
            "promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def verify_resolution(state,report,assessment,resolution):
    expected=resolve(state,report,assessment)
    if type(resolution) is not dict or canonical(resolution)!=canonical(expected):
        raise ValueError("disagreement resolution differs from reference")
    return expected

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkpoint",type=Path)
    p.add_argument("report",type=Path)
    p.add_argument("assessment",type=Path)
    p.add_argument("--sha256",required=True)
    a=p.parse_args()
    print(canonical(resolve(verify(a.checkpoint,a.sha256),
                            json.loads(read_checkpoint(a.report)),
                            json.loads(read_checkpoint(a.assessment)))))

if __name__=="__main__":
    main()
