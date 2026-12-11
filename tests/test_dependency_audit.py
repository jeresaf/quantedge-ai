from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import importlib.util
import unittest

spec=importlib.util.spec_from_file_location("dependency_audit",Path(__file__).resolve().parent.parent/"deployment/dependency_audit.py")
audit=importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

class DependencyAuditTests(unittest.TestCase):
    def wheel(self,root,name,version):
        p=root/(name+"-"+version+"-py3-none-any.whl")
        with ZipFile(p,"w") as z:
            z.writestr(name+"-"+version+".dist-info/METADATA",f"Name: {name}\nVersion: {version}\n")
        return p

    def test_wheel_identities_and_digest(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name,version in audit.EXPECTED.items():
                p=self.wheel(root,name,version)
            records=audit.wheel_lock(root)
            self.assertEqual(set(records),set(audit.EXPECTED))
            self.assertEqual(records[name]["sha256"],sha256(p.read_bytes()).hexdigest())
            self.wheel(root,"unexpected","1.0")
            with self.assertRaises(ValueError):
                audit.wheel_lock(root)

    def test_missing_wheel(self):
        with TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                audit.wheel_lock(Path(tmp))

    def test_exact_scan_coverage_and_findings(self):
        packages=[{"Name":n,"Version":v} for n,v in audit.EXPECTED.items()]
        report={"SchemaVersion":2,"Results":[{"Target":"site-packages","Packages":packages}]}
        result=audit.assess(report,audit.EXPECTED)
        self.assertEqual(result["missing_coverage"],{})
        self.assertEqual(result["security_gate"],"NO_BLOCKING_FINDINGS_REPORTED")
        self.assertFalse(result["release_authorized"])
        report["Results"][0]["Vulnerabilities"]=[{"PkgName":"duckdb","VulnerabilityID":"fixture","Severity":"HIGH"}]
        result=audit.assess(report,audit.EXPECTED)
        self.assertEqual(result["blocking_occurrences"],1)
        self.assertEqual(result["security_gate"],"BLOCKED")
        packages[0]["Version"]="0.0"
        self.assertTrue(audit.assess(report,audit.EXPECTED)["missing_coverage"])

    def test_missing_go_module_not_a_clean_scan(self):
        expected={"filippo.io/age":"v1.2.1"}
        report={"SchemaVersion":2,"Results":[]}
        self.assertEqual(audit.assess(report,expected)["missing_coverage"],expected)
        self.assertEqual(audit.assess(report,expected)["security_gate"],"BLOCKED")

    def test_module_query_does_not_waive_missing_stdlib(self):
        result=audit.assess({"SchemaVersion":2,"Results":[]},{"stdlib":"v1.27.5"})
        self.assertEqual(audit.apply_age_module(result,b"{}")["security_gate"],"BLOCKED")
        clean=audit.assess({"SchemaVersion":2,"Results":[{"Packages":[{"Name":"stdlib","Version":"v1.27.5"}]}]},{"stdlib":"v1.27.5"})
        self.assertEqual(audit.apply_age_module(clean,b"{}")["security_gate"],"NO_BLOCKING_FINDINGS_REPORTED")
        self.assertEqual(audit.apply_age_module(clean,b'{"vulns":[{"id":"fixture"}]}')["security_gate"],"BLOCKED")
        for raw in (b'[]',b'{"error":"unavailable"}',b'{"vulns":[{}]}',b'{"vulns":null}'):
            with self.assertRaises(ValueError):
                audit.apply_age_module(clean,raw)

    def test_patched_crypto_coverage_requires_exact_version(self):
        expected={"stdlib":"v1.27.5","golang.org/x/crypto":"v0.59.0"}
        report={"SchemaVersion":2,"Results":[{"Packages":[{"Name":"stdlib","Version":"v1.27.5"},
                {"Name":"golang.org/x/crypto","Version":"0.59.0"}]}]}
        self.assertEqual(audit.assess(report,expected)["missing_coverage"],{})
        report["Results"][0]["Packages"][1]["Version"]="v0.55.0"
        result=audit.assess(report,expected)
        self.assertEqual(result["missing_coverage"],{"golang.org/x/crypto":"v0.59.0"})
        self.assertEqual(result["security_gate"],"BLOCKED")
