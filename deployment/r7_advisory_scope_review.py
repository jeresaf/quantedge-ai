"""R7: reconcile frozen R5 advisory scope and retained file evidence, never waive.
Run against a fresh extraction of the exact comparative-runtime artifact.
No network, image execution, package mutation or approval authority.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

REVISION = "e76ac58e8391e3d763b7edbf0f80a61a88f88363"
ALPINE = "sha256:868bededa46157e54c291f7d0db289b2e3282f6238e7f93718dde62137a1ac63"
SCRATCH = "sha256:8b7a100c9b58244bc8f1543254d25eb42ae292281b59db432e586d54a17df7ed"
PINNED = {
    "qualification-summary.json": "a33e8981a0ec761cce34e7e424442c887dec0cc024759b1761cd53e7739635c1",
    "open-runtime-review.json": "d410c12767622ce9573d179c825d46507a18fe98663edf38e4ab5cf9887f4517",
}
SCOPES = {
    "CVE-2026-119586": ("sqlite", "sqlite3 CLI recovery",
        ("sqlite3",), ("https://www.sqlite.org/cves.html",
                       "https://nvd.nist.gov/vuln/detail/cve-2026-119586")),
    "CVE-2026-38753": ("busybox", "awk applet",
        ("busybox", "awk", "gawk", "mawk", "ssl_client"),
        ("https://access.redhat.com/security/cve/cve-2026-38753",
         "https://lists.busybox.net/pipermail/busybox/2026-July/092392.html")),
    "CVE-2026-38754": ("busybox", "ash shell",
        ("busybox", "ash", "sh", "ssl_client"),
        ("https://access.redhat.com/security/cve/cve-2026-38754",
         "https://lists.busybox.net/pipermail/busybox/2026-July/092392.html")),
    "CVE-2026-38755": ("busybox", "ash shell",
        ("busybox", "ash", "sh", "ssl_client"),
        ("https://access.redhat.com/security/cve/cve-2026-38755",
         "https://lists.busybox.net/pipermail/busybox/2026-July/092392.html")),
}
EXPECTED = {
    (ident, pkg, version)
    for ident, (origin, *_rest) in SCOPES.items()
    for pkg, version in ([("sqlite-libs", "3.54.1-r0")] if origin == "sqlite"
                         else [(p, "1.38.0-r9") for p in
                               ("busybox", "busybox-binsh", "ssl_client")])
}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

class Evidence:
    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)
        require(self.root.is_dir(), "evidence directory required")
        self.checked = {}

    def read(self, name, expected):
        path = PurePosixPath(name)
        require(not path.is_absolute() and str(path) == name and
                ".." not in path.parts and name != ".", "unsafe evidence path")
        require(isinstance(expected, str) and
                bool(re.fullmatch("[0-9a-f]{64}", expected)), "invalid evidence digest")
        target = self.root / name
        require(target.resolve(strict=True) == target and target.is_file(),
                "symlink or non-file evidence: " + name)
        require(target.stat().st_size <= 32 * 1024 * 1024, "evidence file too large")
        raw = target.read_bytes()
        require(digest(raw) == expected, "evidence digest mismatch: " + name)
        require(self.checked.get(name, expected) == expected, "conflicting evidence digest")
        self.checked[name] = expected
        return raw

    def json(self, name, expected):
        return json.loads(self.read(name, expected))

    def links(self, row, prefix=""):
        links = row["evidence_sha256"]
        require(type(links) is dict and bool(links), "missing evidence links")
        return {n: self.read(prefix + n, h) for n, h in sorted(links.items())}

def key(row):
    return tuple(row[k] for k in ("id", "package", "version"))

def inventory_paths(manifest, inventory):
    declared = {}
    observed = {}
    for row in manifest:
        name = row["path"]
        p = PurePosixPath(name)
        require(p.is_absolute() and str(p) == name and ".." not in p.parts
                and name not in declared, "invalid manifest path")
        identity = {k:v for k,v in row.items() if k != "path"}
        require(set(identity) in ({"sha256"}, {"link"}), "invalid manifest identity")
        declared[name] = identity
    for row in inventory["files"]:
        name = row["path"]
        require(name not in observed and row["kind"] in ("elf", "regular", "symlink"),
                "invalid inventory row")
        observed[name] = ({"link":row["link"]} if row["kind"] == "symlink"
                          else {"sha256":row["sha256"]})
    require(bool(declared) and observed == declared, "inventory differs from manifest")
    return set(declared)

def assess(register, combined, components, applicability, integrity, manifest, inventory):
    for row in (register, combined, components, applicability):
        require(row["source_commit"] == REVISION and row["security_gate"] == "BLOCKED"
                and row["production_admission"] is False and row["release_authorized"] is False,
                "scope or authority mismatch")
    require(register["alpine_image_id"] == combined["image_id"] ==
            components["source_image_id"] == applicability["image_id"] == ALPINE,
            "Alpine image mismatch")
    require(register["scratch_image_id"] == components["image_id"] == SCRATCH
            and integrity["first_image_id"] == SCRATCH
            and integrity["source_image_id"] == ALPINE, "scratch image mismatch")
    require(integrity["status"] == "FILESYSTEM_COMPARISON_PASSED"
            and integrity["scratch_inventory_method"] == "DIGEST_VERIFIED_SAVED_IMAGE_LAYERS"
            and all(integrity[k] == [] for k in ("manifest_mismatches",
                "unexpected_non_directory_paths", "source_content_differences",
                "repeat_filesystem_differences")), "filesystem evidence not qualified")
    require(register["verified_fixes"] == register["verified_not_affected"] ==
            register["waivers"] == components["waivers"] == applicability["waivers"] == 0,
            "unexpected clearance")
    blockers = [r for r in register["rows"] if r["inherited_blocker"]]
    inherited = components["inherited_blockers"]
    scan = [r for r in combined["findings"] if any(
        o["severity"] in ("HIGH", "CRITICAL", "UNKNOWN") for o in r["observations"])]
    for rows in (blockers, inherited, scan):
        require(len(rows) == len(EXPECTED) and {key(r) for r in rows} == EXPECTED,
                "frozen blocker inventory mismatch")
    require(all(r["waived"] is False and r["disposition"] == "OPEN_UNVERIFIED"
                for r in blockers) and all(r["waived"] is False for r in inherited),
            "unexpected blocker disposition")
    paths = inventory_paths(manifest, inventory)
    require(len(paths) == components["files_accounted"] == integrity["declared_paths"],
            "file count mismatch")
    groups = []
    for ident, (origin, scope, names, sources) in sorted(SCOPES.items()):
        rows = [r for r in inherited if r["id"] == ident]
        matches = sorted({p for row in rows for p in row["matched_paths"]})
        require(set(matches) <= paths, "package path absent from inventory")
        for row in rows:
            expected_status = ("SOURCE_PATH_MATCHES_PRESENT" if row["matched_paths"] else
                               "NO_SOURCE_PATH_MATCHES_REQUIRES_REVIEW")
            require(row["status"] == expected_status, "unresolved package identity")
        candidates = sorted(p for p in paths if PurePosixPath(p).name in names)
        libraries = sorted(p for p in paths if PurePosixPath(p).name.startswith("libsqlite3.so")) if origin == "sqlite" else []
        groups.append({"id":ident, "origin":origin, "upstream_scope":scope,
            "source_references":list(sources), "alpine_blocking_occurrences":len(rows),
            "alpine_path_probe":{n:applicability["runtime_surface"]["executables"].get(n) for n in names},
            "scratch_source_package_paths":matches, "scratch_candidate_named_paths":candidates,
            "scratch_sqlite_library_paths":libraries,
            "scope_observation":("CANDIDATE_NAMED_PATH_PRESENT" if candidates else
                "NO_CANDIDATE_NAMED_PATH_IN_DECLARED_INVENTORY"),
            "affected_code_identity":"UNVERIFIED",
            "independent_disposition":"OPEN_UNVERIFIED", "waived":False})
    return {"classification":"FROZEN_R5_ADVISORY_SCOPE_RECONCILIATION_ONLY",
            "source_commit":REVISION, "alpine_image_id":ALPINE, "scratch_image_id":SCRATCH,
            "blocking_occurrences":len(EXPECTED), "distinct_advisories":len(groups),
            "scratch_files_reviewed":len(paths), "findings":groups,
            "scanner_coverage":"UNVERIFIED", "native_provenance":"UNVERIFIED",
            "verified_fixes":0, "verified_not_affected":0, "waivers":0,
            "status":"EVIDENCE_RECONCILED_INDEPENDENT_REVIEW_REQUIRED",
            "security_gate":"BLOCKED", "promotion":"BLOCKED",
            "research_admission":False, "production_admission":False,
            "release_authorized":False, "real_orders":0}

def review(root):
    evidence = Evidence(root)
    summary = evidence.json("qualification-summary.json", PINNED["qualification-summary.json"])
    register = evidence.json("open-runtime-review.json", PINNED["open-runtime-review.json"])
    require(summary["source_commit"] == REVISION and summary["security_gate"] == "BLOCKED"
            and summary["alpine_image_id"] == ALPINE and summary["scratch_image_id"] == SCRATCH,
            "summary scope mismatch")
    require(summary["blocking_occurrences"] == 10 and register["inherited_blockers"] == 10
            and register["review_rows"] == len(register["rows"]) == 19,
            "frozen register count mismatch")
    files = evidence.links(summary)
    evidence.links(register)
    combined = json.loads(files["alpine/combined-security.json"])
    components = json.loads(files["scratch/component-review.json"])
    applicability = json.loads(files["alpine/applicability-review.json"])
    integrity = json.loads(files["scratch/integrity-review.json"])
    evidence.links(combined, "alpine/")
    evidence.links(applicability, "alpine/")
    inputs = evidence.links(components, "scratch/")
    raw = inputs["assembled-files.json"]
    inventory = json.loads(inputs["file-inventory.json"])
    require(digest(raw) == inventory["manifest_sha256"] == integrity["manifest_sha256"],
            "manifest digest mismatch")
    require(json.loads(inputs["inherited-source-security.json"]) == combined,
            "inherited scanner report differs")
    result = assess(register, combined, components, applicability, integrity, json.loads(raw), inventory)
    result["verified_evidence_sha256"] = dict(sorted(evidence.checked.items()))
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_directory")
    args = parser.parse_args()
    print(json.dumps(review(args.artifact_directory), sort_keys=True, indent=2))

if __name__ == "__main__":
    main()
