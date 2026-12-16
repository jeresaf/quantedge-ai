"""Read-only fingerprint reconciliation of five pinned original ledger copies.

Only campaign IDs, budgets, attempt sequence, recorded status and stored digest
columns are queried. No outcome payload, returns, market data or holdout values
are read. This is metadata reconciliation, not revalidation of payload digests.
"""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from deployment.d13_research_handoff import ZIP_SHA
from quantedge.experiment_registry import canonical,digest
from quantedge.phase20_register import require

CLASS="PHASE20_ORIGINAL_LEDGER_FINGERPRINT_RECONCILIATION_ONLY"
ORIGINAL=(15636254158,15636671373,15637271891)
ADDITIONAL={15635462491:("d2b9201cd02124654e6f42bc7ced21ab158ef0ad7dbb2f60ac129af53275f9c0",72555),
            15635242182:("7c26c1252ea168f8931cad1dfd870a16659e5fdd0ae2188f1e45d1b0be6d9cab",72695)}
MAX=2*1024*1024
LEDGERS={
    15636254158:(143360,"6665a32b2d8c1af6e0badacfde7f24ea05ffae65b3a3c0d117619cf5022d4496"),
    15636671373:(262144,"1e9a099389487241b674bac0d709cf59e4f42984b0bdbc7e16be21bd243c70d3"),
    15637271891:(3731456,"2c7d44c50671fc4428e05ed82f75a43e859dc745cecbb9fa246819943ecc8709"),
    15635242182:(270336,"ac1f3697b8f48c4d963ad50096ba9b5df6c5c62c9efe5cab9c73c98dfd36389f"),
    15635462491:(262144,"d73e50fb3d0d850bab240e1724bc6f66caf3eb1c0e16ab589903d586cf5d55e5"),
}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path,size,pin):
    path=Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size==size,"pinned archive size mismatch")
    raw=path.read_bytes();require(sha(raw)==pin,"pinned archive digest mismatch");return raw
def ledger(raw,artifact_id):
    require(artifact_id in LEDGERS,"unknown original ledger")
    size,pin=LEDGERS[artifact_id]
    require(0<len(raw)<=MAX,"bounded archive required")
    with ZipFile(io.BytesIO(raw)) as z:
        matches=[m for m in z.infolist() if m.filename=="experiment.sqlite3"]
        require(len(matches)==1 and not matches[0].is_dir() and matches[0].file_size==size,"standalone ledger required")
        with z.open(matches[0]) as f: data=f.read(size+1)
        require(len(data)==size and sha(data)==pin,"ledger size or fingerprint mismatch")
        return data
def fingerprints(path):
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        require(db.execute("PRAGMA quick_check").fetchall()==[("ok",)] and not db.execute("PRAGMA foreign_key_check").fetchone(),"ledger integrity mismatch")
        rows={}
        for cid,budget in db.execute("SELECT id,budget FROM campaign ORDER BY id"):
            require(re.fullmatch("[0-9a-f]{64}",cid) and type(budget) is int and 0<budget<=2000,"invalid campaign metadata")
            attempts=db.execute("SELECT a.seq,o.status,o.digest FROM attempt a LEFT JOIN outcome o ON a.campaign_id=o.campaign_id AND a.seq=o.seq WHERE a.campaign_id=? ORDER BY a.seq",(cid,)).fetchall()
            require(len(attempts)<=budget and all(seq==j and status in ("OK","FAILED") and re.fullmatch("[0-9a-f]{64}",h or "") for j,(seq,status,h) in enumerate(attempts,1)),"attempt metadata mismatch")
            end=db.execute("SELECT status,digest FROM campaign_end WHERE campaign_id=?",(cid,)).fetchone()
            require(end and end[0] in ("COMPLETE","FAILED") and re.fullmatch("[0-9a-f]{64}",end[1]),"campaign end metadata mismatch")
            rows[cid]={"budget":budget,"attempts":len(attempts),"outcome_status_counts":dict(Counter(x[1] for x in attempts)),
                       "stored_outcome_fingerprints_sha256":digest(attempts),"stored_summary_sha256":end[1],"status":end[0]}
        require(rows and sum(r["attempts"] for r in rows.values())==db.execute("SELECT count(*) FROM attempt").fetchone()[0],"unaccounted attempts")
        return rows
def run(original,additional):
    raw=read(original,1416572,ZIP_SHA)
    with ZipFile(io.BytesIO(raw)) as z:
        archives={i:z.read(str(i)+".zip") for i in ORIGINAL}
    for i,(pin,size) in ADDITIONAL.items():archives[i]=read(additional/(str(i)+".zip"),size,pin)
    records=[];campaigns={}
    with TemporaryDirectory() as d:
        for i,b in archives.items():
            content=ledger(b,i);path=Path(d)/(str(i)+".db");path.write_bytes(content)
            metadata=fingerprints(path)
            for cid,row in metadata.items():campaigns.setdefault(cid,[]).append({"artifact_id":i,**row})
            records.append({"artifact_id":i,"archive_sha256":sha(b),"ledger_sha256":sha(content),"attempts":sum(r["attempts"] for r in metadata.values())})
    rows=[]
    for cid,observations in sorted(campaigns.items()):
        variants={digest({k:v for k,v in x.items() if k!="artifact_id"}) for x in observations}
        rows.append({"campaign_id":cid,"observations":observations,"classification":
                     "MATCHING_STORED_FINGERPRINTS" if len(variants)==1 and len(observations)>1 else
                     "SINGLE_LEDGER" if len(observations)==1 else "DIVERGENT_STORED_FINGERPRINTS"})
    body={"classification":CLASS,"archives":records,"campaigns":rows,"unique_ledger_bytes":len({r["ledger_sha256"] for r in records}),
          "original_attempt_occurrences":sum(r["attempts"] for r in records if r["artifact_id"] in ORIGINAL),
          "additional_attempt_occurrences":sum(r["attempts"] for r in records if r["artifact_id"] in ADDITIONAL),
          "total_attempt_occurrences":sum(r["attempts"] for r in records),"distinct_campaign_ids":len(rows),
          "matching_campaign_ids":sum(r["classification"]=="MATCHING_STORED_FINGERPRINTS" for r in rows),
          "divergent_campaign_ids":sum(r["classification"]=="DIVERGENT_STORED_FINGERPRINTS" for r in rows),
          "outcome_payloads_read":False,"payload_digests_revalidated":False,"holdout_contents_accessed":False,
          "historical_completeness":"INCOMPLETE","effective_independent_trials":None,
          "new_attempts_authorized":0,"economic_evaluations":0,"holdout_release_authorized":False,
          "research_admission":False,"production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--original",type=Path,required=True)
    p.add_argument("--additional",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    r=run(a.original,a.additional)
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical({k:v for k,v in r.items() if k not in ("campaigns","archives")}))
if __name__=="__main__":main()
