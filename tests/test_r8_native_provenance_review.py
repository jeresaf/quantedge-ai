import unittest
from copy import deepcopy
from deployment.r8_native_provenance_review import reconcile_native, sbom_locations, equal_fields

H = "a"*64
P = "/usr/local/bin/python3.13"
L = "/lib/libc.so"
def fixture():
    rows = [{"path":P,"sha256":H,"source_packages":[]},
            {"path":L,"sha256":"b"*64,"source_packages":["musl"]}]
    component = {"native_files":deepcopy(rows)}
    native = {"native_files":[dict(rows[0],machine="x86-64",provenance_status="PYTHON_INSTALL_TREE_PATH_ONLY",
                   dependency_candidates=[{"needed":"libc.so","candidate_paths":[L],"status":"ONE_NAME_MATCH"}],
                   interpreter_candidate=L),
              dict(rows[1],machine="x86-64",provenance_status="APK_SOURCE_PATH_MATCH_ONLY",
                   dependency_candidates=[],interpreter_candidate=None)],
              "path_aliases":{"/usr/local/bin/python":P}}
    inventory = {"files":[{"path":r["path"],"sha256":r["sha256"],"kind":"elf"} for r in rows]}
    probe = {"modules":[],"executables":[{"path":P,"sha256":H,"returncode":0}]}
    packages = {"musl":{"name":"musl","version":"fixture","origin":"musl"}}
    sbom = {"artifacts":[{"id":"fixture-id","name":"python","version":"3.13","type":"binary",
                         "locations":[{"path":"/usr/local/bin/python"}]}]}
    return component,native,inventory,probe,packages,sbom

class R8NativeProvenanceTests(unittest.TestCase):
    def test_join_preserves_unverified_status(self):
        result = reconcile_native(*fixture())
        self.assertEqual((result["native_count"],result["unattributed_native_count"],
                          result["source_package_path_matches"],result["direct_loader_probe_count"]),(2,1,1,1))
        self.assertEqual(result["verified_build_provenance"],0)
        python = next(r for r in result["native_files"] if r["path"] == P)
        self.assertEqual(python["dependencies"][0]["candidates"],[{"path":L,"sha256":"b"*64}])
        self.assertEqual(python["sbom_location_hints"][0]["artifact_id"],"fixture-id")
        self.assertEqual(python["build_provenance"],"UNVERIFIED")

    def test_tampered_digest(self):
        args = fixture()
        args[2]["files"][0]["sha256"]="c"*64
        with self.assertRaisesRegex(ValueError,"digest mismatch"):
            reconcile_native(*args)

    def test_missing_native_file(self):
        args = fixture()
        args[2]["files"].pop()
        with self.assertRaisesRegex(ValueError,"inventory mismatch"):
            reconcile_native(*args)

    def test_unknown_dependency_and_owner(self):
        args = fixture()
        args[1]["native_files"][0]["dependency_candidates"][0]["candidate_paths"]=["/missing"]
        with self.assertRaisesRegex(ValueError,"dependency target"):
            reconcile_native(*args)
        args = fixture()
        args[4].clear()
        with self.assertRaisesRegex(ValueError,"source package"):
            reconcile_native(*args)

    def test_loader_identity_mismatch(self):
        args = fixture()
        args[3]["executables"][0]["sha256"]="c"*64
        with self.assertRaisesRegex(ValueError,"loader probe identity"):
            reconcile_native(*args)

    def test_sbom_duplicate_and_path_only(self):
        args = fixture()
        sbom=args[-1]
        sbom["artifacts"][0]["locations"]=[{"path":"python"}]
        self.assertEqual(sbom_locations(sbom,{P},{}),{P:[]})
        sbom["artifacts"]*=2
        with self.assertRaisesRegex(ValueError,"duplicate SBOM"):
            sbom_locations(sbom,{P},{})

    def test_semantic_report_drift(self):
        with self.assertRaisesRegex(ValueError,"semantic mismatch"):
            equal_fields({"status":"PASS"},{"status":"FAIL"},"loader")
