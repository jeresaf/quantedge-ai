import unittest
from deployment.d13_cross_engine_review import cdx_query,trivy_observations

class CrossEngineTests(unittest.TestCase):
    def setUp(self):
        self.a={"id":"a","type":"apk","name":"sqlite-libs","version":"3.54.1-r0",
                "metadata":{"package":"sqlite-libs","version":"3.54.1-r0",
                            "architecture":"x86_64","originPackage":"sqlite"}}
        self.doc=cdx_query([self.a,{"type":"binary"}],"payload")

    def test_source_origin_and_apk_only(self):
        c=self.doc["components"][1]
        self.assertEqual(c["name"],"sqlite-libs")
        self.assertIn({"name":"aquasecurity:trivy:SrcName","value":"sqlite"},c["properties"])
        self.assertIn("distro=3.25.0",c["purl"])
        self.assertEqual(len(self.doc["components"]),2)

    def test_empty_output_does_not_imply_coverage(self):
        r=trivy_observations(self.doc,{"SchemaVersion":2,"Results":[]})
        self.assertFalse(r["query_inventory_recognized"])
        self.assertEqual(r["missing_packages"],[("sqlite-libs","3.54.1-r0")])

    def test_recognition_and_findings(self):
        r={"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Type":"alpine",
             "Packages":[{"Name":"sqlite-libs","Version":"3.54.1-r0"}],
             "Vulnerabilities":[{"PkgName":"sqlite-libs","InstalledVersion":"3.54.1-r0","VulnerabilityID":"fixture"}]}]}
        obs=trivy_observations(self.doc,r)
        self.assertTrue(obs["query_inventory_recognized"])
        self.assertEqual(len(obs["findings"]),1)
        r["Results"][0]["Vulnerabilities"][0]["PkgName"]="unexpected"
        with self.assertRaises(ValueError): trivy_observations(self.doc,r)

    def test_duplicate_identity_rejected(self):
        with self.assertRaises(ValueError): cdx_query([self.a,self.a],"payload")
