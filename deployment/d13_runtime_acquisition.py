"""Compare frozen native bytes against the original upstream base, not a rebuilt tag."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from .r7_advisory_scope_review import Evidence, PINNED, REVISION, EXPECTED, require
from .r8_native_provenance_review import review, sbom_locations
from .scratch_integrity_review import inventory

BASE = "python@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d"

def fingerprint(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def base_identity(inspect):
    require(type(inspect) is list and len(inspect)==1,"single base inspection required")
    row=inspect[0]
    require(row["Os"]=="linux" and row["Architecture"]=="amd64","wrong base platform")
    require(any(x.split("@")[-1]==BASE.split("@")[-1] for x in row["RepoDigests"]),
            "upstream repository digest mismatch")
    require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}",row["Id"])),"invalid inspected base ID")
    require(bool(row["RootFS"]["Layers"]) and all(
        re.fullmatch(r"sha256:[0-9a-f]{64}",x) for x in row["RootFS"]["Layers"]),"invalid base layers")
    return row["Id"]

def compare(rows,base,sbom):
    require(bool(rows) and len({r["path"] for r in rows})==len(rows),"invalid native inventory")
    paths={r["path"] for r in rows}
    # Base SBOM locations are hints only. Do not transfer locations from a different binary.
    hints=sbom_locations(sbom,paths,{})
    output=[]
    for r in sorted(rows,key=lambda x:x["path"]):
        p=r["path"]
        b=base.get(p)
        status=("BASE_PATH_MISSING" if b is None else "BASE_PATH_NOT_REGULAR" if b["kind"]!="file"
                else "EXACT_UPSTREAM_BASE_BYTE_MATCH" if b["sha256"]==r["sha256"]
                else "BASE_PATH_BYTES_DIFFER")
        output.append({"path":p,"frozen_sha256":r["sha256"],
            "base_sha256":b.get("sha256") if b else None,"status":status,
            "source_package_hints":r["source_packages"],"frozen_attribution_class":r["attribution_class"],
            "base_sbom_location_hints":hints[p],
            "frozen_sbom_location_hints":r["sbom_location_hints"],
            "base_sbom_hint_applies_to_matching_bytes":status=="EXACT_UPSTREAM_BASE_BYTE_MATCH" and bool(hints[p]),
            "authenticated_build_provenance":"UNVERIFIED"})
    return output

def candidate_packages(rows, blockers=()):
    """Consume comparison output, plus exact inherited blocker packages."""
    specs=set()
    packages=[p for row in rows for p in row["source_package_hints"]]
    packages.extend({"name":r["package"],"version":r["version"]} for r in blockers)
    for p in packages:
        name,version=p["name"],p["version"]
        require(bool(re.fullmatch(r"[A-Za-z0-9_+.-]+",name)) and not name.startswith("-")
                and bool(re.fullmatch(r"[A-Za-z0-9_+.:~-]+",version)),"unsafe package identity")
        specs.add(name+"="+version)
    return sorted(specs)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("frozen",type=Path)
    p.add_argument("acquisition",type=Path)
    p.add_argument("base_export",type=Path)
    a=p.parse_args()
    frozen=Evidence(a.frozen)
    summary=frozen.json("qualification-summary.json",PINNED["qualification-summary.json"])
    register=frozen.json("open-runtime-review.json",PINNED["open-runtime-review.json"])
    blockers=[r for r in register["rows"] if r["inherited_blocker"]]
    require(len(blockers)==len(EXPECTED) and
            {(r["id"],r["package"],r["version"]) for r in blockers}==EXPECTED,
            "frozen blocker inventory mismatch")
    linked=frozen.links(summary)
    stdlib=json.loads(linked["stdlib-usage-review.json"])
    build=json.loads(frozen.links(stdlib)["alpine/build-evidence.json"])
    require(build["source_commit"]==REVISION and build["resolved_base"]==BASE,"frozen base mismatch")
    native=review(a.frozen)
    root=a.acquisition
    inspect=json.loads((root/"base-inspect.json").read_text())
    ident=base_identity(inspect)
    base=inventory(a.base_export)
    sbom=json.loads((root/"base-syft.json").read_text())
    rows=compare(native["native_files"],base,sbom)
    require(len(rows)==102,"frozen native count mismatch")
    counts=dict(sorted(Counter(r["status"] for r in rows).items()))
    report={"classification":"UPSTREAM_BASE_BYTE_ATTRIBUTION_AND_CATALOG_COMPARISON_ONLY",
        "source_commit":REVISION,"resolved_base":BASE,"inspected_base_id":ident,
        "base_export_sha256":fingerprint(a.base_export),"native_count":len(rows),
        "base_byte_match_counts":counts,
        "previously_unattributed_exact_base_matches":sum(r["status"]=="EXACT_UPSTREAM_BASE_BYTE_MATCH"
            and not r["source_package_hints"] for r in rows),
        "native_paths_with_frozen_sbom_hints":sum(bool(r["frozen_sbom_location_hints"]) for r in rows),
        "native_paths_with_matching_base_sbom_hints":sum(r["base_sbom_hint_applies_to_matching_bytes"] for r in rows),
        "native_files":rows,"package_specs":candidate_packages(rows,blockers),
        "verified_build_provenance":0,"independent_scanner_coverage":"UNVERIFIED",
        "verified_fixes":0,"verified_not_affected":0,"waivers":0,"security_gate":"BLOCKED",
        "production_admission":False,"research_admission":False,"release_authorized":False,
        "real_orders":0,"actual_api_spend":0,"promotion":"BLOCKED",
        "evidence_sha256":{n:fingerprint(root/n) for n in ("base-inspect.json","base-syft.json")},
        "frozen_evidence_sha256":native["verified_evidence_sha256"]}
    (root/"base-native-attribution.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    (root/"package-specs.txt").write_text("\n".join(report["package_specs"])+"\n")
    print(json.dumps({k:v for k,v in report.items() if k not in ("native_files","frozen_evidence_sha256")},sort_keys=True))

if __name__=="__main__":
    main()
