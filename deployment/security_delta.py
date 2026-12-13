"""Compare two exact vulnerability triage records; never waive findings."""
import argparse
from collections import Counter
import json
from pathlib import Path
from quantedge.experiment_registry import digest
from quantedge.signed_budget import hex_value

MAX_BYTES=8*1024*1024
FIELDS=("blocking_occurrences","with_reported_fix","without_reported_fix",
        "affected_package_groups","release_authorized","source_commit","image_id","scan_sha256")

def flatten(record):
    if type(record) is not dict or set(record)!=set(FIELDS):
        raise ValueError("invalid triage record")
    if (record["release_authorized"] is not False or
        not hex_value(record["source_commit"],40) or
        not hex_value(record["scan_sha256"],64) or
        type(record["image_id"]) is not str or
        not record["image_id"].startswith("sha256:") or
        not hex_value(record["image_id"][7:],64)):
        raise ValueError("invalid triage identity")
    groups=record["affected_package_groups"]
    if type(groups) is not list or len(groups)>10000:
        raise ValueError("invalid package groups")
    seen=set(); rows=[]
    for g in groups:
        if type(g) is not dict or set(g)!={"class","target","package","installed_version","findings"}:
            raise ValueError("invalid group")
        key=tuple(g[k] for k in ("class","target","package","installed_version"))
        if any(type(v) is not str or not 1<=len(v)<=1024 for v in key) or key in seen:
            raise ValueError("invalid or duplicate package group")
        seen.add(key)
        fs=g["findings"]
        if type(fs) is not list or not fs:raise ValueError("empty findings")
        for f in fs:
            if type(f) is not dict or set(f)!={"id","severity","fixed_version"}:
                raise ValueError("invalid finding")
            if (type(f["id"]) is not str or not 1<=len(f["id"])<=256 or
                f["severity"] not in ("HIGH","CRITICAL","UNKNOWN") or
                (f["fixed_version"] is not None and
                 (type(f["fixed_version"]) is not str or not 1<=len(f["fixed_version"])<=1024))):
                raise ValueError("invalid blocking finding")
            rows.append((*key,f["id"],f["severity"],f["fixed_version"]))
            if len(rows)>100000:raise ValueError("finding count limit")
    with_fix=sum(r[-1] is not None for r in rows)
    for k,n in (("blocking_occurrences",len(rows)),("with_reported_fix",with_fix),
                ("without_reported_fix",len(rows)-with_fix)):
        if type(record[k]) is not int or record[k]!=n:raise ValueError("triage count mismatch")
    return Counter(rows)

def render(counter):
    keys=("class","target","package","installed_version","id","severity","fixed_version")
    return [dict(zip(keys,row),occurrences=count) for row,count in
            sorted(counter.items(),key=lambda item:tuple("" if x is None else x for x in item[0]))]

def compare(previous,current):
    a,b=flatten(previous),flatten(current)
    removed=a-b;added=b-a;shared=a&b
    result={"classification":"SECURITY_SCAN_DELTA_ONLY",
            "previous":{"triage_sha256":digest(previous),"source_commit":previous["source_commit"],
                        "image_id":previous["image_id"],"scan_sha256":previous["scan_sha256"],
                        "blocking_occurrences":sum(a.values())},
            "current":{"triage_sha256":digest(current),"source_commit":current["source_commit"],
                       "image_id":current["image_id"],"scan_sha256":current["scan_sha256"],
                       "blocking_occurrences":sum(b.values())},
            "unchanged_occurrences":sum(shared.values()),"removed_occurrences":sum(removed.values()),
            "added_occurrences":sum(added.values()),"no_longer_reported":render(removed),
            "newly_reported":render(added),"current_with_reported_fix":current["with_reported_fix"],
            "remediation_verified":False,"source_authenticity":"UNVERIFIED",
            "security_disposition":"BLOCKED" if b else "INDEPENDENT_REVIEW_REQUIRED",
            "waivers":0,"release_authorized":False,"production_admission":False}
    return dict(result,sha256=digest(result))

def load(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_BYTES:
        raise ValueError("bounded triage file required")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError("duplicate JSON key")
            result[k]=v
        return result
    raw=path.read_bytes()
    if len(raw)>MAX_BYTES:raise ValueError("triage size limit")
    return json.loads(raw,object_pairs_hook=unique)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("previous",type=Path);p.add_argument("current",type=Path)
    a=p.parse_args()
    print(json.dumps(compare(load(a.previous),load(a.current)),sort_keys=True))
if __name__=="__main__":main()
