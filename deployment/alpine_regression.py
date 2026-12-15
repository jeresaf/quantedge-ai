"""Run portable repository regressions in the candidate runtime.
The Debian-specific tracker version comparison module remains in full host CI.
"""
import sys
import unittest
from pathlib import Path

def main():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    suite = unittest.defaultTestLoader.discover("tests")
    def cases(node):
        if isinstance(node, unittest.TestSuite):
            for child in node:
                yield from cases(child)
        else:
            yield node
    excluded = []
    selected = []
    for case in cases(suite):
        if case.id().startswith("test_debian_review.DebianReviewTests."):
            excluded.append(case.id())
        else:
            selected.append(case)
    if len(excluded) != 4 or not selected:
        raise RuntimeError("unexpected Debian-only exclusion inventory")
    print("Host-only Debian tests:", *excluded, sep="\n", flush=True)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(selected))
    return 0 if result.wasSuccessful() else 1

if __name__ == "__main__":
    raise SystemExit(main())
