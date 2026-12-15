import unittest
from deployment.d13_scanner_coverage import bind_inventory,coverage
H="a"*64
class D13ScannerCoverageTests(unittest.TestCase):
    def test_native_binding_and_non_native_difference(self):
        manifest=[{"path":"/a","sha256":H},{"path":"/b","sha256":H}]
        inv={"files":[{"path":"/a","kind":"elf","sha256":H},{"path":"/b","kind":"regular","sha256":H}]}
        observed={"/a":{"kind":"file","sha256":H},"/b":{"kind":"file","sha256":"b"*64}}
        r=bind_inventory(manifest,inv,observed)
        self.assertTrue(r["native_byte_equivalent"])
        self.assertFalse(r["declared_content_equivalent"])
        self.assertFalse(r["full_image_identity_equivalent"])
        observed["/extra"]={"kind":"file","sha256":H}
        self.assertFalse(bind_inventory(manifest,inv,observed)["native_byte_equivalent"])
        observed.pop("/extra");observed["/a"]["sha256"]="b"*64
        self.assertEqual(bind_inventory(manifest,inv,observed)["native_differences"],["/a"])

    def test_file_digest_is_not_package_coverage(self):
        native=[{"path":"/a","sha256":H,"source_packages":[{"name":"p","version":"1"}]}]
        sbom={"files":[{"id":"f","location":{"path":"/a"},"digests":[{"algorithm":"sha256","value":H}]}],"artifacts":[]}
        r=coverage(native,sbom,{"SchemaVersion":2,"Results":[]},{"matches":[]})
        self.assertEqual(r["file_digest_counts"],{"SCANNER_DIGEST_MATCH":1})
        self.assertEqual(r["expected_native_apk_missing_from_syft"],[("p","1")])
        self.assertEqual(r["native_files"][0]["component_vulnerability_coverage"],"UNVERIFIED")
        self.assertEqual(r["native_paths_with_package_location_hints"],0)

    def test_missing_conflicting_and_linked_catalog(self):
        native=[{"path":"/a","sha256":H,"source_packages":[{"name":"p","version":"1"}]},
                {"path":"/b","sha256":H,"source_packages":[]}]
        sbom={"files":[{"id":"f","location":{"path":"/a"},"digests":[{"algorithm":"sha256","value":"b"*64}]}],
              "artifacts":[{"id":"p","name":"p","version":"1","type":"apk","locations":[{"path":"/a"}]}]}
        trivy={"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Type":"alpine","Packages":[{"Name":"p","Version":"1"}]}]}
        r=coverage(native,sbom,trivy,{"matches":[]})
        self.assertEqual(r["file_digest_counts"],{"SCANNER_DIGEST_CONFLICT":1,"SCANNER_DIGEST_MISSING":1})
        self.assertEqual(r["expected_native_apk_missing_from_syft"],[])
        self.assertEqual(r["expected_native_apk_missing_from_trivy"],[])
        self.assertEqual(r["native_paths_with_package_location_hints"],1)
