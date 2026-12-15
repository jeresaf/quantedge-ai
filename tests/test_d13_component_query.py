import unittest
import json
from copy import deepcopy
from deployment.d13_component_query import projections,group_native,finding_rows,EXACT,BASE,STATUS,reconcile_coverage

H="a"*64
class D13ComponentQueryTests(unittest.TestCase):
    def setUp(self):
        self.raw={"distro":{"id":"alpine"},"artifacts":[{"id":"raw","type":"binary","name":"python","version":"3"}]}
        self.source={"distro":self.raw["distro"],"artifacts":[
            {"id":"src","name":"libapk","version":"3.0.11-r0","type":"apk","language":"",
             "cpes":[],"purl":"pkg:apk/alpine/libapk@3.0.11-r0","metadataType":"apk-db-entry",
             "metadata":{"package":"libapk","originPackage":"apk-tools","version":"3.0.11-r0",
                         "architecture":"x86_64","url":"https://example.invalid","files":[{"path":"/lib/a"},{"path":"/extra"}]}}]}
        self.key=("libapk","3.0.11-r0")
        self.row={"path":"/lib/a","sha256":H,"evidence":EXACT,"origin":"apk-tools"}

    def test_exact_projection_separate_from_raw(self):
        a,b,rows=projections(self.raw,self.source,{self.key:[self.row]})
        self.assertEqual(len(self.raw["artifacts"]),1)
        self.assertEqual(len(a["artifacts"]),2)
        self.assertEqual(a,b)
        self.assertEqual(a["artifacts"][-1]["metadata"]["files"],[{"path":"/lib/a"}])
        self.assertFalse(rows[0]["installed_package_claim"])

    def test_historical_only_in_broader_projection(self):
        a,b,rows=projections(self.raw,self.source,{self.key:[dict(self.row,evidence=BASE)]})
        self.assertEqual(a,self.raw)
        self.assertEqual(len(b["artifacts"]),2)
        self.assertEqual(rows[0]["evidence_level"],BASE)

    def test_unknown_path_rejected(self):
        with self.assertRaises(ValueError):
            projections(self.raw,self.source,{self.key:[dict(self.row,path="/unknown")]})

    def test_group_native_requires_exact_bytes(self):
        owner={"name":"libapk","version":"3.0.11-r0","origin":"apk-tools"}
        n=[{"path":"/lib/a","sha256":H,"source_packages":[owner]}]
        base={"native_files":[{"path":"/lib/a","frozen_sha256":H,"source_package_hints":[owner],
                              "status":"EXACT_UPSTREAM_BASE_BYTE_MATCH","base_sha256":H}]}
        spec="libapk=3.0.11-r0"
        p={"payload_rows":[{"path":"/lib/a","package":spec,"frozen_sha256":H,
                            "status":EXACT,"payload_sha256":H}],
           "packages":{spec:{"status":STATUS,"elf":{"/lib/a":H}}}}
        self.assertEqual(group_native(n,base,p)[self.key][0]["evidence"],EXACT)
        p["payload_rows"][0]["payload_sha256"]="b"*64
        with self.assertRaises(ValueError): group_native(n,base,p)

    def test_findings_must_belong_to_query(self):
        a={"name":"python","version":"3","type":"binary"}
        s={"matches":[{"artifact":a,"vulnerability":{"id":"fixture","severity":"High"}}]}
        self.assertEqual(finding_rows(s,self.raw)[0]["id"],"fixture")
        with self.assertRaises(ValueError): finding_rows(s,{"artifacts":[]})

    def test_serialized_package_identities_reconcile(self):
        current={"file_digest_counts":{"SCANNER_DIGEST_MATCH":102},
                 "expected_native_apk_identities":15,
                 "expected_native_apk_missing_from_syft":[("libapk","3.0.11-r0")],
                 "expected_native_apk_missing_from_trivy":[("libffi","3.8.2-r1")],
                 "native_files":[{"path":"/lib/example","sha256":H}]}
        retained=json.loads(json.dumps(current))
        self.assertNotEqual(retained,current)
        reconcile_coverage(retained,current)
        for field in ("expected_native_apk_missing_from_syft","native_files"):
            bad=deepcopy(retained)
            bad[field]=[]
            with self.assertRaisesRegex(ValueError,field):
                reconcile_coverage(bad,current)

    def test_coverage_counts_and_missing_field_fail_closed(self):
        current={"file_digest_counts":{"SCANNER_DIGEST_MATCH":102},
                 "expected_native_apk_identities":15,"native_files":[]}
        retained=dict(current)
        del retained["native_files"]
        with self.assertRaisesRegex(ValueError,"native_files"):
            reconcile_coverage(retained,current)
        with self.assertRaisesRegex(ValueError,"count mismatch"):
            reconcile_coverage(current,dict(current,expected_native_apk_identities=14))
        with self.assertRaisesRegex(ValueError,"native_files"):
            reconcile_coverage(dict(current,native_files=False),dict(current,native_files=0))
