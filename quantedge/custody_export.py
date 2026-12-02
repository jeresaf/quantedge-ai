"""Owner-exportable custody bundle of exact already published research archives."""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
import json
import shutil
import argparse
from .artifact_review import run
from .workflow_inventory import load,summarize
from .research_program import catalog
from .experiment_registry import canonical,digest

def bundle(source,output,evidence):
    source,output,evidence=map(Path,(source,output,evidence))
    if output.exists() or output.is_symlink(): raise ValueError("fresh custody destination required")
    manifest=evidence/"research-artifacts-v1.json";programme=evidence/"research-program-v1.json"
    inventory=evidence/"workflow-inventory-v1.json"
    reviewed=run(source,programme,manifest)
    reconciled=summarize(load(inventory),catalog(programme))
    sources=json.loads(manifest.read_bytes())
    output.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage=Path(tmp)/"bundle";stage.mkdir()
        for name in ("research-artifacts-v1.json","research-program-v1.json","workflow-inventory-v1.json"):
            shutil.copyfile(evidence/name,stage/name)
        for item in sources:
            name=str(item["id"])+".zip"
            shutil.copyfile(source/name,stage/name)
            if sha256((stage/name).read_bytes()).hexdigest()!=item["sha256"]:
                raise ValueError("archive changed during copy")
        (stage/"artifact-review.json").write_text(canonical(reviewed)+"\n")
        (stage/"workflow-reconciliation.json").write_text(canonical(reconciled)+"\n")
        # Revalidate copied originals and manifests, not just source paths.
        if run(stage,stage/"research-program-v1.json",stage/"research-artifacts-v1.json")!=reviewed:
            raise ValueError("copied archive review mismatch")
        if summarize(load(stage/"workflow-inventory-v1.json"),catalog(stage/"research-program-v1.json"))!=reconciled:
            raise ValueError("copied inventory review mismatch")
        entries=[{"name":p.name,"bytes":p.stat().st_size,"sha256":sha256(p.read_bytes()).hexdigest()} for p in sorted(stage.iterdir())]
        index={"schema":1,"classification":"OWNER_EXPORT_CANDIDATE","files":entries,
               "verified_original_attempts":reviewed["reviewed_attempts"],
               "explicit_logged_evaluation_executions":reconciled["explicit_logged_evaluation_executions"],
               "historical_completeness":"INCOMPLETE","external_custody":"NOT_ESTABLISHED","promotion":"BLOCKED"}
        (stage/"bundle-index.json").write_text(canonical(dict(index,sha256=digest(index)))+"\n")
        stage.rename(output)
    return dict(index,sha256=digest(index))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path);p.add_argument("output",type=Path)
    p.add_argument("--evidence",type=Path,default=Path("evidence"))
    a=p.parse_args();print(canonical(bundle(a.source,a.output,a.evidence)))
if __name__=="__main__":main()
