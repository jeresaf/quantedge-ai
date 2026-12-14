"""Bounded reference messages derived from fixed synthetic supervisor receipts.

No transport, role invocation, executable content or admission authority.
"""
import argparse
import hashlib
import json
from pathlib import Path

from .experiment_registry import canonical,digest
from .intelligence_portability import FORMAT,verify_bytes,verify,read_checkpoint

CLASSIFICATION="SYNTHETIC_RECEIPT_MESSAGING_ONLY"
MAX_MESSAGES=18

def verified_state(state):
    raw=(canonical({"format":FORMAT,"state":state})+"\n").encode()
    return verify_bytes(raw,hashlib.sha256(raw).hexdigest())

def project(state):
    state=verified_state(state)
    task_id=digest(state["task"])
    prior={}
    messages=[]
    previous=digest({"classification":CLASSIFICATION,"task_sha256":task_id})
    for recipient in state["events"]:
        # Sort by sender transition sequence, not JSON dictionary ordering.
        parents=recipient["input_receipts"]
        if any(role not in prior or prior[role]["sha256"]!=sha for role,sha in parents.items()):
            raise ValueError("unresolved parent receipt")
        ordered=sorted(parents,key=lambda role:prior[role]["seq"])
        for role in ordered:
            sender=prior[role]
            body={"schema":1,"sequence":len(messages)+1,"type":"DEPENDENCY_RECEIPT",
                  "task_sha256":task_id,"sender":role,"recipient":recipient["role"],
                  "sender_receipt_sha256":sender["sha256"],
                  "recipient_receipt_sha256":recipient["sha256"],
                  "sender_status":sender["status"],"sender_product":sender["product"],
                  "previous":previous}
            previous=digest(body)
            messages.append(dict(body,sha256=previous))
        prior[recipient["role"]]=recipient
    if len(messages)>MAX_MESSAGES:
        raise ValueError("message bound exceeded")
    result={"classification":CLASSIFICATION,"task_sha256":task_id,
            "checkpoint_sha256":state["sha256"],"checkpoint_cursor":state["cursor"],
            "checkpoint_status":state["status"],"messages":messages,"head":previous,
            "model_calls":0,"agent_implementations_invoked":0,"economic_evaluations":0,
            "real_orders":0,"holdout_accessed":False,"production_admission":False,
            "promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def verify_transcript(state,transcript):
    expected=project(state)
    if type(transcript) is not dict or canonical(transcript)!=canonical(expected):
        raise ValueError("transcript differs from reference")
    return expected

def accept_message(state,accepted,incoming):
    """Advance a bounded in-memory audit prefix, not the supervisor itself."""
    expected=project(state)["messages"]
    if type(accepted) is not list or len(accepted)>len(expected):
        raise ValueError("invalid message prefix")
    if canonical(accepted)!=canonical(expected[:len(accepted)]):
        raise ValueError("invalid accepted message prefix")
    if len(accepted)==len(expected):
        raise PermissionError("no further messages in checkpoint")
    if type(incoming) is not dict or canonical(incoming)!=canonical(expected[len(accepted)]):
        raise PermissionError("duplicate, out-of-order or invalid message")
    # Return fresh reference objects; caller-supplied content is not stored.
    return expected[:len(accepted)+1]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    for action in ("project","verify"):
        a=sub.add_parser(action)
        a.add_argument("checkpoint",type=Path)
        a.add_argument("--sha256",required=True)
        if action=="verify":
            a.add_argument("transcript",type=Path)
    args=p.parse_args()
    state=verify(args.checkpoint,args.sha256)
    if args.action=="project":
        result=project(state)
    else:
        raw=read_checkpoint(args.transcript)
        result=verify_transcript(state,json.loads(raw))
        if raw!=(canonical(result)+"\n").encode():
            raise ValueError("noncanonical transcript encoding")
    print(canonical(result))

if __name__=="__main__":
    main()
