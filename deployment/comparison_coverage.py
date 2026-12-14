"""Conservative coverage evidence; never authorizes runtime promotion."""
import json
import sys
from pathlib import Path
from hashlib import sha256

def assess(report, log):
    metadata = report.get("Metadata", {})
    os = metadata.get("OS") or {}
    warnings = [line for line in log.splitlines() if any(
        token in line.lower() for token in ("warn", "unsupported", "not on the eol list", "end of life"))]
    # Absence of a warning is not affirmative proof of advisory feed coverage.
    return {"classification": "SCANNER_COVERAGE_REVIEW_ONLY",
            "os": os, "warnings": warnings,
            "coverage": "WARNING_REQUIRES_REVIEW" if warnings else "UNVERIFIED",
            "independent_coverage_verified": False,
            "release_authorized": False, "production_admission": False}

def main(root):
    root = Path(root)
    raw = (root/"vulnerabilities.json").read_bytes()
    log = (root/"scanner.log").read_bytes()
    result = assess(json.loads(raw), log.decode("utf-8", errors="replace"))
    result.update(scan_sha256=sha256(raw).hexdigest(),
                  scanner_log_sha256=sha256(log).hexdigest())
    (root/"coverage.json").write_text(json.dumps(result, sort_keys=True, indent=2)+"\n")

if __name__ == "__main__":
    main(sys.argv[1])
