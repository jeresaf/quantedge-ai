import unittest
from deployment.combined_runtime_review import assess

class CombinedRuntimeTests(unittest.TestCase):
    def review(self,trivy=None,grype=None):
        return assess(trivy or {"SchemaVersion":2,"Results":[{"Class":"os-pkgs"}]},
            grype or {"matches":[]},{"missing_from_syft":[],"extra_in_syft":[]},
            {"independent_coverage_verified":False},{"feeds":{}},{"counts":{},"rows":[]})
    def test_grype_blocker_survives_clean_trivy(self):
        r=self.review(grype={"matches":[{"vulnerability":{"id":"CVE-fixture","severity":"High",
            "fix":{"versions":["2"],"state":"fixed"}},"artifact":{"name":"p","version":"1"}}]})
        self.assertEqual(r["blocking_occurrences"],1)
        self.assertEqual(r["findings"][0]["observations"][0]["reported_fixes"],["2"])
        self.assertIn("SCANNER_BLOCKERS",r["reasons"])
    def test_union_retains_disagreement(self):
        r=self.review({"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Vulnerabilities":[
            {"VulnerabilityID":"CVE-fixture","PkgName":"p","InstalledVersion":"1","Severity":"LOW"}]}]},
            {"matches":[{"vulnerability":{"id":"CVE-fixture","severity":"High"},
                         "artifact":{"name":"p","version":"1"}}]})
        self.assertEqual(r["finding_count"],1)
        self.assertEqual(r["blocking_occurrences"],1)
        self.assertEqual(len(r["findings"][0]["observations"]),2)
    def test_clean_reports_still_blocked(self):
        r=self.review()
        self.assertEqual(r["security_gate"],"BLOCKED")
        self.assertFalse(r["release_authorized"])
        self.assertIn("SCANNER_COVERAGE_UNVERIFIED",r["reasons"])
