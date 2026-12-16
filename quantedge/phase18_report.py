"""Phase 18G retained deployment report reconciliation, not release approval."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import zipfile
from . import operational_audit as audit
from .experiment_registry import canonical,digest
from .point_in_time_fixture import AUTHORITY

CLASS="PHASE18_RETAINED_DEPLOYMENT_REPORTS_ONLY"
NAMES=tuple(sorted(("audit-after.json","audit-before.json","audit-reopened.json",
    "audit-restored-after.json","audit-restored.json","audit-tests.log","audit-workload.json",
    "backup.json","compose.txt","corruption.txt","custody-build.txt","isolation.txt",
    "pins.json","probe-restart.json","probe-restored.json","probe.json","restore.json","workload.json")))
LIMIT=8*1024*1024
BASELINE={"commit":"67915d7caa3dce7ccd5536af0fc4798a64b63c24","run":49778119000,
          "artifact":16989130489,"zip_sha256":"998d9a0bfa1ed40e9da988bcd5dfcf7fac4cfb8d1c7f838f6737ec203788ee16"}

def require(ok,message):
    if not ok:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def regular(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=LIMIT,"bounded regular report required")
    with path.open("rb") as f:raw=f.read(LIMIT+1)
    require(0<len(raw)<=LIMIT,"report size mismatch")
    return raw

def directory(path):
    p=Path(path)
    require(p.is_dir() and not p.is_symlink() and {x.name for x in p.iterdir()}==set(NAMES)|{"SHA256SUMS"},
            "exact deployment report inventory required")
    return {n:regular(p/n) for n in (*NAMES,"SHA256SUMS")}

def archive(path,pin):
    raw=regular(Path(path))
    require(sha(raw)==pin,"archive pin mismatch")
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist()
        require(len(rows)==len(NAMES)+1 and {r.filename for r in rows}==set(NAMES)|{"SHA256SUMS"}
                and all(not r.is_dir() and 0<r.file_size<=LIMIT and (r.external_attr>>16)&0o170000 in (0,0o100000) for r in rows)
                and sum(r.file_size for r in rows)<=LIMIT,"unsafe deployment report archive")
        return {r.filename:z.read(r) for r in rows}

def manifest(files,pin):
    require(set(files)==set(NAMES)|{"SHA256SUMS"},"report inventory mismatch")
    raw=files["SHA256SUMS"]
    require(sha(raw)==pin,"manifest pin mismatch")
    lines=raw.decode("ascii").splitlines()
    expected={n:sha(files[n]) for n in NAMES}
    actual={}
    for line in lines:
        m=re.fullmatch(r"([0-9a-f]{64})  \./([a-z0-9.-]+)",line)
        require(m is not None and m[2] not in actual,"invalid report manifest")
        actual[m[2]]=m[1]
    require(actual==expected,"report file checksum mismatch")

def row(files,name):
    raw=files[name];r=json.loads(raw)
    require(type(r) is dict and raw==(canonical(r)+"\n").encode(),"noncanonical report: "+name)
    return r

def audit_chain(r,config):
    events=r["events"];require(type(events) is list and len(events)<=audit.MAX_EVENTS,"audit size mismatch")
    head=digest(config);counts=Counter()
    for seq,e in enumerate(events,1):
        event=audit.normalize(e["method"],e["route"],None if e["role"]=="UNAUTHENTICATED" else e["role"],e["status"])
        require(canonical(e)==canonical(audit.receipt(seq,head,event)),"audit receipt mismatch")
        head=e["sha256"];counts[str(e["status"])]+=1
    alerts=[]
    if counts["0"]>=2:alerts.append("TLS_DENIALS")
    if sum(counts[k] for k in ("401","403","429"))>=2:alerts.append("ACCESS_DENIALS")
    if counts["405"]:alerts.append("WRITE_DENIED")
    if any(int(k)>=500 and v for k,v in counts.items()):alerts.append("SERVER_ERRORS")
    if len(events)>=audit.MAX_EVENTS*9//10:alerts.append("AUDIT_CAPACITY_NEAR")
    expected={"classification":audit.CLASS,"head":head,"total":len(events),"capacity":audit.MAX_EVENTS,
              "counts":{k:v for k,v in counts.items() if v},"alerts":alerts,"events":events}
    require(canonical(r)==canonical(expected),"audit summary mismatch")
    return r

def probe(r,a):
    require(r["classification"]=="ISOLATED_PRIVATE_DASHBOARD_FIXTURE_ONLY"
            and r["network"]=="loopback-only" and r["runtime_uid"]==10002
            and r["tls_version"]=="TLSv1.3" and r["role_checks"]==4
            and r["promotion"]=="BLOCKED" and r["production_admission"] is False
            and type(r["real_orders"]) is int and r["real_orders"]==0
            and type(r["economic_evaluations"]) is int and r["economic_evaluations"]==0
            and all(r[k] is True for k in ("anonymous_denied","other_ca_valid_client_denied",
                                           "client_certificate_pin_enforced","write_denied")),"transport report mismatch")
    m=r["metrics"];prefix=a["events"][:-1]
    require(a["events"][-1]["route"]=="/metrics" and a["events"][-1]["status"]==200
            and m["audit_count"]==len(prefix) and m["audit_head"]==prefix[-1]["sha256"]
            and m["response_counts"]==dict(Counter(str(e["status"]) for e in prefix))
            and m["audit_capacity"]==audit.MAX_EVENTS and m["alerts"]==a["alerts"]
            and m["classification"]=="PRIVATE_FIXTURE_HEALTH_ONLY" and m["status"]=="READY"
            and m["snapshot_status"]=="VERIFIED_AT_STARTUP" and m["production_admission"] is False,
            "probe not linked to audit prefix")

def workload(r,delta):
    expected=(("viewer","/",200),("viewer","/research",403),("auditor","/research",200),
              ("administrator","/administration",200),("viewer","/healthz",200),("auditor","/metrics",200))*4
    results=r["results"]
    require(type(results) is list and len(results)==24,"workload coverage mismatch")
    require([(x["role"],x["route"],x["status"]) for x in results]==list(expected),"workload scope mismatch")
    times=sorted(x["elapsed_ms"] for x in results)
    require(all(type(x) in (int,float) and math.isfinite(x) and x>=0 for x in times),"invalid timing")
    require(r["classification"]=="PRIVATE_FIXTURE_CONCURRENT_WORKLOAD_ONLY"
            and r["requests"]==24 and r["workers"]==4 and r["counts"]=={"200":20,"403":4}
            and r["audit_delta"]==25 and r["p95_ms"]==times[22] and r["max_ms"]==times[-1]
            and r["timing_disposition"]=="DESCRIPTIVE_ONLY" and r["production_admission"] is False,"workload summary mismatch")
    require(len(delta)==26 and all(e["method"]=="GET" for e in delta)
            and all((e["role"],e["route"],e["status"])==("auditor","/metrics",200) for e in (delta[0],delta[-1]))
            and Counter((e["role"],e["route"],e["status"]) for e in delta[1:-1])==Counter(expected),
            "workload audit linkage mismatch")

def reconcile(files,pin):
    manifest(files,pin)
    pins=row(files,"pins.json");config=audit.identity(**pins)
    before,reopened,after,worked,restored,final=(audit_chain(row(files,n),config) for n in
        ("audit-before.json","audit-reopened.json","audit-after.json","audit-workload.json",
         "audit-restored.json","audit-restored-after.json"))
    require(before==reopened and worked==restored,"restart or restore equality mismatch")
    require([a["total"] for a in (before,after,worked,final)]==[11,22,48,59],"audit coverage mismatch")
    for a,b in ((before,after),(after,worked),(worked,final)):
        require(b["events"][:a["total"]]==a["events"],"audit prefix mismatch")
    for n,a in (("probe.json",before),("probe-restart.json",after),("probe-restored.json",final)):
        probe(row(files,n),a)
    w=row(files,"workload.json");workload(w,worked["events"][after["total"]:])
    b=row(files,"backup.json");r=row(files,"restore.json")
    require(b==r and b["classification"]=="PHASE18_QUIESCED_DASHBOARD_EVIDENCE_ONLY"
            and b["files"]==17 and b["credentials_included"] is False and b["production_admission"] is False
            and b["summary"]["audit_events"]==worked["total"] and b["summary"]["audit_head"]==worked["head"]
            and b["summary"]["production_admission"] is False,"recovery report mismatch")
    for k in ("manifest_sha256","ciphertext_sha256"):
        require(re.fullmatch("[0-9a-f]{64}",b[k]) is not None,"recovery digest missing")
    require(files["isolation.txt"].strip()==b"none true {}"
            and files["corruption.txt"].strip()==b"AUDIT_CORRUPTION_FAIL_CLOSED","isolation or corruption report mismatch")
    require(all(x in files["compose.txt"] for x in (b"network_mode: none",b"read_only: true",b"no-new-privileges:true",b"10001:10001")),"compose report mismatch")
    log=files["audit-tests.log"].decode()
    require(len(re.findall(r"(?m)^Ran 5 tests in ",log))==2 and len(re.findall(r"(?m)^OK$",log))==2
            and "FAILED" not in log,"focused test log mismatch")
    body={"classification":CLASS,"status":"PASS_RETAINED_REPORT_RECONCILIATION_ONLY",
          "manifest_sha256":pin,"verified_reports":len(NAMES),"focused_tests_reported":10,
          "audit_counts":[before["total"],after["total"],worked["total"],final["total"]],
          "restart_equal":True,"restore_equal":True,"recovery_files_reported":b["files"],
          "backup_manifest_sha256":b["manifest_sha256"],"backup_ciphertext_sha256":b["ciphertext_sha256"],
          "final_audit_head":final["head"],"workload":{"requests":24,"workers":4,"counts":w["counts"],
              "p95_ms":w["p95_ms"],"max_ms":w["max_ms"],"timing_disposition":"DESCRIPTIVE_ONLY"},
          "limitations":["Retained reports, not independent replay of deleted ciphertext",
                         "Same-host fixture recovery, not physical disaster recovery",
                         "Trusted local audit; no independent rollback protection",
                         "No production credential custody, remote identity or release",
                         "No calibrated performance or availability budget"],**AUTHORITY}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path);p.add_argument("--manifest-pin",required=True)
    p.add_argument("--zip-pin");p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    files=archive(a.source,a.zip_pin) if a.zip_pin else directory(a.source)
    r=reconcile(files,a.manifest_pin)
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical(r))

if __name__=="__main__":main()
