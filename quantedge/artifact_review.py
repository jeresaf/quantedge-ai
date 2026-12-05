"""Review exact retained research artifacts without running a financial experiment."""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
from zipfile import ZipFile
from contextlib import closing
import argparse
import json
import sqlite3
from .ledger_review import review,hash_id,MAX_BYTES
from .research_program import catalog
from .experiment_registry import canonical,digest

def verify_zip(path,expected,study):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_BYTES:
        raise ValueError("bounded artifact required")
    if sha256(path.read_bytes()).hexdigest()!=expected["sha256"]:
        raise ValueError("artifact archive digest mismatch")
    with TemporaryDirectory() as tmp, ZipFile(path) as z:
        root=Path(tmp);members=z.infolist()
        if sorted(m.filename for m in members)!=sorted(expected["files"]) or len({m.filename for m in members})!=len(members):
            raise ValueError("unexpected artifact member inventory")
        if sum(m.file_size for m in members)>MAX_BYTES:
            raise ValueError("artifact expansion exceeds budget")
        for m in members:
            # Exact flat filenames only; never extract paths provided by ZIP.
            if m.filename not in ("BTCUSDT.json","ETHUSDT.json","report.json","experiment.sqlite3"):
                raise ValueError("unsupported member")
            (root/m.filename).write_bytes(z.read(m))
        ledger=review(root/"experiment.sqlite3")
        reports=[]
        for name in expected["files"]:
            if not name.endswith(".json"): continue
            envelope=json.loads((root/name).read_bytes())
            if type(envelope) is not dict or set(envelope)!={"report","sha256"}:
                raise ValueError("unexpected report envelope")
            report=envelope["report"];h=envelope["sha256"]
            if not hash_id(h) or digest(report)!=h:
                raise ValueError("report digest mismatch")
            if report["status"]!="EXPLORATORY_ONLY" or report["promotion"]!="BLOCKED" or report["holdout_accessed"] is not False:
                raise ValueError("unexpected report authority")
            match=[c for c in ledger["campaigns"] if c["campaign_id"]==report["campaign_id"]]
            if len(match)!=1 or match[0]["summary_sha256"]!=h or match[0]["status"]!="COMPLETE" or match[0]["attempts"]!=report["attempts"]:
                raise ValueError("report does not match ledger")
            # Retain exact report fingerprints and candidate screen totals.
            rows=report["candidates"]
            if any(type(r["descriptive_screen"]) is not bool for r in rows):
                raise ValueError("invalid screen status")
            reports.append({"campaign_id":report["campaign_id"],"sha256":h,"attempts":report["attempts"],
                            "candidates":len(rows),"screens_passed":sum(r["descriptive_screen"] for r in rows)})
        if len(reports)!=len(ledger["campaigns"]) or len({r["campaign_id"] for r in reports})!=len(reports):
            raise ValueError("unrepresented or duplicate campaigns")
        if sorted(r["sha256"] for r in reports)!=sorted(study["report_sha256"]):
            raise ValueError("catalogue report mismatch")
        for key in ("attempts","candidates","screens_passed"):
            if sum(r[key] for r in reports)!=study[key]: raise ValueError("catalogue count mismatch")
        if ledger["attempts"]!=study["attempts"] or ledger["ok"]!=ledger["attempts"]:
            raise ValueError("ledger attempt count mismatch")
        return {"study":study["study"],"artifact_id":expected["id"],"archive_sha256":expected["sha256"],
                "ledger_review_sha256":ledger["review_sha256"],"reports":reports,"attempts":ledger["attempts"],
                "promotion":"BLOCKED"}

def run(directory,programme,manifest):
    data=catalog(programme)
    manifest=Path(manifest)
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size>65536: raise ValueError("invalid artifact manifest")
    sources=json.loads(manifest.read_bytes())
    if type(sources) is not list or [s["study"] for s in sources]!=[s["study"] for s in data["studies"]]:
        raise ValueError("artifact inventory mismatch")
    reviewed=[]
    for src,study in zip(sources,data["studies"]):
        if type(src["id"]) is not int or src["id"]<=0 or src["run"]!=study["run"] or not hash_id(src["sha256"]):
            raise ValueError("invalid source reference")
        reviewed.append(verify_zip(Path(directory)/(str(src["id"])+".zip"),src,study))
    result={"status":"RETAINED_ARTIFACT_REVIEW_ONLY","studies":reviewed,
            "reviewed_attempts":sum(s["attempts"] for s in reviewed),
            "historical_completeness":"INCOMPLETE","promotion":"BLOCKED","holdout_release_authorized":False}
    return dict(result,sha256=digest(result))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory",type=Path);p.add_argument("--catalogue",type=Path,default=Path("evidence/research-program-v1.json"))
    p.add_argument("--manifest",type=Path,default=Path("evidence/research-artifacts-v1.json"))
    a=p.parse_args();print(canonical(run(a.directory,a.catalogue,a.manifest)))
if __name__=="__main__":main()
