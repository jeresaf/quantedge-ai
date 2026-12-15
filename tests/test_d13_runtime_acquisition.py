import unittest
from deployment.d13_runtime_acquisition import BASE,base_identity,compare,candidate_packages

H="a"*64
class D13AcquisitionTests(unittest.TestCase):
    def test_exact_platform_and_digest(self):
        row={"Os":"linux","Architecture":"amd64","RepoDigests":[BASE],"Id":"sha256:"+H,
             "RootFS":{"Layers":["sha256:"+H]}}
        self.assertEqual(base_identity([row]),"sha256:"+H)
        with self.assertRaises(ValueError):
            base_identity([dict(row,Architecture="arm64")])
        with self.assertRaises(ValueError):
            base_identity([dict(row,RepoDigests=["python@sha256:"+"b"*64])])

    def test_binary_match_and_catalog_hints(self):
        paths=["/a","/b","/c","/d"]
        rows=[dict(path=p,sha256=H,source_packages=[],attribution_class="UNATTRIBUTED",
                   sbom_location_hints=[]) for p in paths]
        base={"/a":{"kind":"file","sha256":H},"/b":{"kind":"file","sha256":"b"*64},
              "/c":{"kind":"symlink","link":"a"}}
        sbom={"artifacts":[{"id":"1","name":"python","version":"x","type":"binary",
                            "locations":[{"path":"/a"},{"path":"/b"}]}]}
        r=compare(rows,base,sbom)
        self.assertEqual([x["status"] for x in r],["EXACT_UPSTREAM_BASE_BYTE_MATCH",
            "BASE_PATH_BYTES_DIFFER","BASE_PATH_NOT_REGULAR","BASE_PATH_MISSING"])
        self.assertTrue(r[0]["base_sbom_hint_applies_to_matching_bytes"])
        self.assertFalse(r[1]["base_sbom_hint_applies_to_matching_bytes"])
        self.assertTrue(all(x["authenticated_build_provenance"]=="UNVERIFIED" for x in r))

    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            compare([{"path":"/a"},{"path":"/a"}],{},{"artifacts":[]})

    def test_package_inventory(self):
        row={"source_package_hints":[{"name":"sqlite-libs","version":"3.54.1-r0"}]}
        self.assertEqual(candidate_packages([row,row]),["sqlite-libs=3.54.1-r0"])
        with self.assertRaises(ValueError):
            candidate_packages([{"source_package_hints":[{"name":"--bad","version":"1"}]}])

    def test_comparison_to_package_inventory(self):
        rows=[{"path":"/lib/libsqlite3.so","sha256":H,
               "source_packages":[{"name":"sqlite-libs","version":"3.54.1-r0"}],
               "attribution_class":"APK_SOURCE_PATH_MATCH_ONLY","sbom_location_hints":[]},
              {"path":"/usr/local/bin/python","sha256":H,
               "source_packages":[],"attribution_class":"PYTHON_INSTALL_TREE_PATH_ONLY",
               "sbom_location_hints":[]}]
        compared=compare(rows,{},{"artifacts":[]})
        self.assertEqual(candidate_packages(compared),["sqlite-libs=3.54.1-r0"])
        blockers=[{"package":"busybox","version":"1.38.0-r9"},
                  {"package":"busybox-binsh","version":"1.38.0-r9"},
                  {"package":"ssl_client","version":"1.38.0-r9"},
                  {"package":"sqlite-libs","version":"3.54.1-r0"}]
        self.assertEqual(candidate_packages(compared,blockers),
                         ["busybox-binsh=1.38.0-r9","busybox=1.38.0-r9",
                          "sqlite-libs=3.54.1-r0","ssl_client=1.38.0-r9"])

    def test_invalid_blocker_package_rejected(self):
        with self.assertRaises(ValueError):
            candidate_packages([], [{"package":"../busybox","version":"1.38.0-r9"}])

class D13PayloadReviewTests(unittest.TestCase):
    def test_complete_status_inventory(self):
        from deployment.d13_package_payload_review import parse_status,STATUS
        self.assertEqual(parse_status("x=1\t"+STATUS,["x=1"]),{"x=1":STATUS})
        with self.assertRaises(ValueError):
            parse_status("x=1\t"+STATUS,["x=1","y=2"])
        with self.assertRaises(ValueError):
            parse_status("x=1\t"+STATUS+"\nx=1\t"+STATUS,["x=1"])

    def test_payload_identity_scope(self):
        from deployment.d13_package_payload_review import compare_payloads
        rows=[{"path":"/usr/bin/openssl","frozen_sha256":H,
               "source_package_hints":[{"name":"openssl","version":"1"}]}]
        for elf,status in (({"/usr/bin/openssl":H},"EXACT_APK_PAYLOAD_BYTE_MATCH"),
            ({"/usr/bin/openssl":"b"*64},"PAYLOAD_BYTES_DIFFER"),({},"PAYLOAD_PATH_MISSING"),
            (None,"PAYLOAD_UNAVAILABLE")):
            self.assertEqual(compare_payloads(rows,{"openssl=1":{"elf":elf}})[0]["status"],status)
