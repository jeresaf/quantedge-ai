import argparse, hashlib, json
from dataclasses import asdict
from pathlib import Path
from .core import Spec, fixture
from . import batch,event

def main():
    p=argparse.ArgumentParser(description='Synthetic paper-only research parity check')
    p.add_argument('--spec',default='examples/strategy.json')
    args=p.parse_args()
    spec=Spec.load(args.spec)
    bars=fixture()
    a,b=batch.run(bars,spec),event.run(bars,spec)
    if a != b:
        raise SystemExit('FAIL: independent replay disagreement')
    result={'classification':'SYNTHETIC_ONLY_NOT_PROFITABILITY_EVIDENCE','mode':'PAPER','parity':'PASS','bars':len(bars),'fill_count':len(a.fills),'spec_sha256':hashlib.sha256(Path(args.spec).read_bytes()).hexdigest(),'fixture_sha256':hashlib.sha256(json.dumps([asdict(x) for x in bars],default=str,sort_keys=True).encode()).hexdigest(),'result':asdict(a)}
    print(json.dumps(result,default=str,indent=2))

if __name__=='__main__': main()
