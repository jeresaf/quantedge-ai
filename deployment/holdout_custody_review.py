"""Verify signed sealed-custody evidence, never grant access or admission."""
import argparse
import json
from pathlib import Path
from quantedge.admission import RESERVED_START, RESERVED_END
from quantedge.experiment_registry import canonical,digest
from quantedge.signed_budget import hex_value,timestamp,verify_signature

DOMAIN=b"QUANTEDGE-HOLDOUT-CUSTODY-EVIDENCE-V1\x00"
ROLES=("custodian","reviewer")
ZERO="0"*64
MAX_EVENTS=1000

def fields(value,keys):
    if type(value) is not dict or set(value)!=set(keys):
        raise ValueError("unexpected custody fields")

def message(checkpoint):
    return DOMAIN+canonical(checkpoint).encode("utf-8")

def verify(envelope,trust,expected_checkpoint):
    fields(trust,("custodian_key","reviewer_key","protocol_sha256","implementation_commit"))
    for key in ("custodian_key","reviewer_key","protocol_sha256"):
        if not hex_value(trust[key],64):raise ValueError("invalid trust reference")
    if not hex_value(trust["implementation_commit"],40) or trust["custodian_key"]==trust["reviewer_key"]:
        raise ValueError("distinct role keys and implementation identity required")
    if not hex_value(expected_checkpoint,64):raise ValueError("independent checkpoint required")
    fields(envelope,("commitment","events","checkpoint","signatures"))
    c=envelope["commitment"]
    fields(c,("schema","classification","protocol_sha256","implementation_commit",
              "manifest_sha256","period","created_at","release_authorized"))
    if (type(c["schema"]) is not int or c["schema"]!=1 or
        c["classification"]!="SEALED_CUSTODY_EVIDENCE_ONLY" or
        c["release_authorized"] is not False or
        c["period"]!=[RESERVED_START.isoformat(),RESERVED_END.isoformat()] or
        not hex_value(c["manifest_sha256"],64)):
        raise ValueError("invalid sealed commitment")
    for key in ("protocol_sha256","implementation_commit"):
        if c[key]!=trust[key]:raise PermissionError("trusted scope mismatch")
    created=timestamp(c["created_at"]);cid=digest(c)
    events=envelope["events"]
    if type(events) is not list or not 2<=len(events)<=MAX_EVENTS:
        raise ValueError("bounded sealed journal required")
    previous=ZERO;last=created;denied=0
    for i,event in enumerate(events,1):
        fields(event,("seq","at","action","commitment_sha256","previous_sha256","sha256"))
        action=("COMMITMENT_RECORDED" if i==1 else
                "SEALED" if i==len(events) else "ACCESS_DENIED")
        if (type(event["seq"]) is not int or event["seq"]!=i or event["action"]!=action or
            event["commitment_sha256"]!=cid or event["previous_sha256"]!=previous):
            raise ValueError("journal order or scope mismatch")
        at=timestamp(event["at"])
        if at<last:raise ValueError("journal clock regression")
        h=digest({k:v for k,v in event.items() if k!="sha256"})
        if event["sha256"]!=h:raise ValueError("journal digest mismatch")
        previous=h;last=at
        denied+=action=="ACCESS_DENIED"
    cp=envelope["checkpoint"]
    fields(cp,("schema","classification","trust_sha256","commitment_sha256",
               "event_count","journal_head_sha256","sealed_at","release_authorized"))
    expected={"schema":1,"classification":"SEALED_CUSTODY_CHECKPOINT_ONLY",
              "trust_sha256":digest(trust),"commitment_sha256":cid,
              "event_count":len(events),"journal_head_sha256":previous,
              "sealed_at":last.isoformat(),"release_authorized":False}
    if (type(cp["schema"]) is not int or type(cp["event_count"]) is not int or
        cp["release_authorized"] is not False or cp!=expected):
        raise ValueError("checkpoint binding mismatch")
    if digest(cp)!=expected_checkpoint:raise PermissionError("independent checkpoint mismatch")
    fields(envelope["signatures"],ROLES)
    for role in ROLES:
        verify_signature(trust[role+"_key"],envelope["signatures"][role],message(cp))
    result={"classification":"SIGNED_SEALED_CUSTODY_REVIEW_ONLY",
            "checkpoint_sha256":expected_checkpoint,"commitment_sha256":cid,
            "journal_events":len(events),"recorded_denials":denied,
            "signatures_verified":2,"independent_role_identity":"UNVERIFIED",
            "manifest_contents":"NOT_ACCESSED","external_access_history":"UNVERIFIED",
            "new_attempts_authorized":0,"holdout_release_authorized":False,
            "promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def load(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>1024*1024:
        raise ValueError("bounded custody evidence required")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError("duplicate JSON key")
            result[k]=v
        return result
    raw=path.read_bytes()
    if len(raw)>1024*1024:raise ValueError("evidence size limit")
    return json.loads(raw,object_pairs_hook=unique)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("envelope",type=Path)
    p.add_argument("--trusted",required=True,type=Path)
    p.add_argument("--checkpoint",required=True)
    a=p.parse_args()
    print(json.dumps(verify(load(a.envelope),load(a.trusted),a.checkpoint),sort_keys=True))
if __name__=="__main__":main()
