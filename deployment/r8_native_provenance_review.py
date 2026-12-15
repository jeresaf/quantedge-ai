"""Frozen R5 native identity and SBOM reconciliation; no provenance certification."""
import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import PurePosixPath
import re

from .r7_advisory_scope_review import Evidence, PINNED, REVISION, ALPINE, SCRATCH, require, digest, inventory_paths
from .scratch_component_review import assess as component_assess, packages
from .scratch_native_review import assess as native_assess
from .scratch_loader_review import assess as loader_assess
from .stdlib_usage_review import reconcile_scans

def equal_fields(rebuilt, retained, label):
    require(all(k in retained and retained[k] == v for k,v in rebuilt.items()),
            label + " retained semantic mismatch")

def indexed(rows):
    result = {}
    for row in rows:
        p = row["path"]
        require(isinstance(p,str) and p.startswith("/") and str(PurePosixPath(p)) == p
                and ".." not in PurePosixPath(p).parts and p not in result, "invalid native path")
        require(isinstance(row["sha256"],str) and bool(re.fullmatch("[0-9a-f]{64}",row["sha256"])),
                "invalid native digest")
        result[p] = row
    return result

def sbom_locations(sbom, paths, aliases):
    """Exact location hints only; no package provenance inferred from a cataloger."""
    result = {p:[] for p in paths}
    seen = set()
    artifacts = sbom["artifacts"]
    require(type(artifacts) is list, "invalid SBOM inventory")
    for a in artifacts:
        ident = a["id"]
        require(isinstance(ident,str) and bool(ident) and ident not in seen, "duplicate SBOM artifact")
        seen.add(ident)
        for location in a.get("locations",[]):
            # Cataloger path is not an authenticated build identity.
            for field in ("path","accessPath","realPath"):
                p = location.get(field)
                if not isinstance(p,str) or not p.startswith("/") or ".." in PurePosixPath(p).parts:
                    continue
                canonical = aliases.get(p,p)
                if canonical in result:
                    row = {"artifact_id":ident,"name":a["name"],"version":a["version"],
                           "type":a["type"],"observed_path":p,"location_field":field}
                    if row not in result[canonical]:
                        result[canonical].append(row)
    return {p:sorted(rows,key=lambda r:(r["artifact_id"],r["observed_path"],r["location_field"]))
            for p,rows in result.items()}

def reconcile_native(components, native, inventory, probe, source_packages, sbom):
    files = indexed([r for r in inventory["files"] if r["kind"] == "elf"])
    comp = indexed(components["native_files"])
    elf = indexed(native["native_files"])
    require(bool(files) and set(files) == set(comp) == set(elf), "native path inventory mismatch")
    aliases = native["path_aliases"]
    require(all(p in elf for p in aliases.values()), "unknown native alias target")
    hints = sbom_locations(sbom, elf, aliases)
    observed = indexed(probe["modules"] + probe["executables"])
    require(set(observed) <= set(elf), "unknown loader probe file")
    for p,row in observed.items():
        require(row["sha256"] == elf[p]["sha256"] and row["returncode"] == 0,
                "loader probe identity or status mismatch")
    rows = []
    for p in sorted(elf):
        c,n,f = comp[p],elf[p],files[p]
        require(c["sha256"] == n["sha256"] == f["sha256"], "native file digest mismatch")
        require(c["source_packages"] == n["source_packages"], "source ownership mismatch")
        owners = c["source_packages"]
        require(type(owners) is list and len(set(owners)) == len(owners) and
                set(owners) <= set(source_packages), "unknown source package")
        location_class = ("APK_SOURCE_PATH_MATCH_ONLY" if owners else
                          "PYTHON_INSTALL_TREE_PATH_ONLY" if p.startswith("/usr/local/") else "UNATTRIBUTED")
        require(n["provenance_status"] == location_class, "native attribution label mismatch")
        deps = []
        for dep in n["dependency_candidates"]:
            targets = dep["candidate_paths"]
            require(type(targets) is list and len(targets) == len(set(targets))
                    and set(targets) <= set(elf), "invalid dependency target")
            deps.append({"needed":dep["needed"],"status":dep["status"],
                         "candidates":[{"path":t,"sha256":elf[t]["sha256"]} for t in targets]})
        interp = n["interpreter_candidate"]
        require(interp is None or interp in elf, "unknown interpreter target")
        rows.append({"path":p,"sha256":n["sha256"],"machine":n["machine"],
                     "identity_scope":"RETAINED_DIGEST_MATCH_ONLY",
                     "source_packages":[source_packages[k] for k in sorted(owners)],
                     "attribution_class":location_class,"sbom_location_hints":hints[p],
                     "aliases":sorted(a for a,t in aliases.items() if t == p),
                     "dependencies":deps,"interpreter_candidate":interp,
                     "direct_loader_probe":p in observed,
                     "build_provenance":"UNVERIFIED",
                     "required_evidence":(
                         ["SIGNED_PACKAGE_BUILD_AND_EXACT_BINARY_BINDING"] if owners else
                         ["AUTHENTICATED_PYTHON_BUILD_RECIPE_AND_BINARY_BINDING"] if location_class == "PYTHON_INSTALL_TREE_PATH_ONLY" else
                         ["AUTHENTICATED_COMPONENT_IDENTITY_AND_BUILD_BINDING"])})
    counts = dict(sorted(Counter(r["attribution_class"] for r in rows).items()))
    return {"native_files":rows,"native_count":len(rows),"attribution_counts":counts,
            "source_package_path_matches":sum(bool(r["source_packages"]) for r in rows),
            "unattributed_native_count":sum(not r["source_packages"] for r in rows),
            "sbom_location_hint_count":sum(bool(r["sbom_location_hints"]) for r in rows),
            "direct_loader_probe_count":sum(r["direct_loader_probe"] for r in rows),
            "verified_build_provenance":0}

def review(root):
    e = Evidence(root)
    summary = e.json("qualification-summary.json", PINNED["qualification-summary.json"])
    register = e.json("open-runtime-review.json", PINNED["open-runtime-review.json"])
    require(summary["source_commit"] == register["source_commit"] == REVISION
            and summary["alpine_image_id"] == register["alpine_image_id"] == ALPINE
            and summary["scratch_image_id"] == register["scratch_image_id"] == SCRATCH
            and summary["security_gate"] == register["security_gate"] == "BLOCKED",
            "frozen evidence lineage mismatch")
    files = e.links(summary)
    e.links(register)
    def get(name):
        return json.loads(files[name])
    component = get("scratch/component-review.json")
    native = get("scratch/native-review.json")
    loader = get("scratch/loader-review.json")
    integrity = get("scratch/integrity-review.json")
    scan = get("scratch/scan-review.json")
    stdlib = get("stdlib-usage-review.json")
    combined = get("alpine/combined-security.json")
    for row in (component,native,loader,stdlib):
        require(row["source_commit"] == REVISION and row["image_id"] == SCRATCH
                and row["source_image_id"] == ALPINE and row["security_gate"] == "BLOCKED"
                and row["release_authorized"] is False and row["production_admission"] is False,
                "native report lineage or authority mismatch")
    require(integrity["first_image_id"] == SCRATCH and integrity["source_image_id"] == ALPINE
            and integrity["status"] == "FILESYSTEM_COMPARISON_PASSED"
            and integrity["scratch_inventory_method"] == "DIGEST_VERIFIED_SAVED_IMAGE_LAYERS",
            "integrity evidence mismatch")
    inputs = e.links(component,"scratch/")
    native_inputs = e.links(native,"scratch/")
    loader_inputs = e.links(loader,"scratch/")
    scan_inputs = e.links(scan,"scratch/")
    stdlib_inputs = e.links(stdlib)
    require(native_inputs["component-review.json"] == files["scratch/component-review.json"]
            and loader_inputs["native-review.json"] == files["scratch/native-review.json"]
            and native_inputs["assembled-files.json"] == inputs["assembled-files.json"],
            "native dependency evidence mismatch")
    raw = inputs["assembled-files.json"]
    manifest = json.loads(raw)
    inventory = json.loads(inputs["file-inventory.json"])
    require(digest(raw) == inventory["manifest_sha256"] == integrity["manifest_sha256"],
            "manifest lineage mismatch")
    inventory_paths(manifest,inventory)
    apk = inputs["source-apk-installed.txt"].decode()
    require(json.loads(inputs["inherited-source-security.json"]) == combined
            and scan_inputs["inherited-source-security.json"] == inputs["inherited-source-security.json"],
            "source security inheritance mismatch")
    equal_fields(component_assess(apk,manifest,inventory,combined),component,"component")
    equal_fields(native_assess(deepcopy(native["native_files"]),manifest),native,"native")
    probe = json.loads(loader_inputs["loader-probe.json"])
    require(probe["native_review_sha256"] == digest(files["scratch/native-review.json"]),
            "loader probe lineage mismatch")
    rebuilt_loader = loader_assess(native,probe)
    equal_fields(rebuilt_loader,loader,"loader")
    require(loader["status"] == "PASS" and loader["extension_count"] == 77
            and loader["executable_count"] == 2, "frozen loader coverage mismatch")
    require(scan_inputs["grype.json"] == stdlib_inputs["scratch/grype.json"],
            "scanner report mismatch")
    sbom = json.loads(scan_inputs["syft.json"])
    comparison = reconcile_scans(json.loads(stdlib_inputs["alpine/grype.json"]),
                                 json.loads(scan_inputs["grype.json"]))
    require(comparison == stdlib["scanner_comparison"]
            and comparison["scratch_occurrences"] == scan["grype_matches"] == 9
            and len(sbom["artifacts"]) == scan["syft_artifacts"], "scanner inventory mismatch")
    result = reconcile_native(component,native,inventory,probe,packages(apk),sbom)
    require(result["native_count"] == summary["scratch_native_count"] == 102
            and result["unattributed_native_count"] == summary["scratch_unattributed_native_count"] == 81
            and result["source_package_path_matches"] == 21
            and result["direct_loader_probe_count"] == 79, "frozen native coverage mismatch")
    return dict(result,classification="FROZEN_R5_NATIVE_PROVENANCE_QUEUE_ONLY",
                source_commit=REVISION,alpine_image_id=ALPINE,scratch_image_id=SCRATCH,
                status="NATIVE_IDENTITIES_RECONCILED_PROVENANCE_UNVERIFIED",
                scanner_comparison=comparison,scanner_coverage="UNVERIFIED",
                full_native_execution_coverage="UNVERIFIED",native_provenance="UNVERIFIED",
                verified_fixes=0,verified_not_affected=0,waivers=0,
                security_gate="BLOCKED",promotion="BLOCKED",research_admission=False,
                production_admission=False,release_authorized=False,real_orders=0,
                verified_evidence_sha256=dict(sorted(e.checked.items())))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("artifact_directory")
    args = p.parse_args()
    print(json.dumps(review(args.artifact_directory),sort_keys=True,indent=2))

if __name__ == "__main__":
    main()
