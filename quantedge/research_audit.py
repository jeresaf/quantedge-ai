"""Read-only research audit command."""
import argparse
from datetime import date
from pathlib import Path
from .ledger_review import review
from .research_program import catalog,assess
from .experiment_registry import canonical

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    r=sub.add_parser("ledger");r.add_argument("path",type=Path)
    a=sub.add_parser("admission");a.add_argument("catalog",type=Path)
    a.add_argument("attempts",type=int);a.add_argument("start",type=date.fromisoformat);a.add_argument("end",type=date.fromisoformat)
    args=p.parse_args()
    if args.action=="ledger": print(canonical(review(args.path)))
    else:
        print(canonical(assess(catalog(args.catalog),args.attempts,start=args.start,end=args.end)))
        raise SystemExit(2)
if __name__=="__main__":main()
