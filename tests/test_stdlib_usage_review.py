import unittest
from deployment.stdlib_usage_review import references,source_audit,reconcile_scans

class StandardLibraryUsageTests(unittest.TestCase):
    def test_imports_by_scope(self):
        r=source_audit({"quantedge/a.py":b"import ssl as tls\nfrom http import client\nfrom . import socket\n",
                        "tests/test_a.py":b"import tarfile\n"})
        self.assertEqual(r["target_import_statement_counts"]["ssl"]["quantedge"],1)
        self.assertEqual(r["target_import_statement_counts"]["http"]["quantedge"],1)
        self.assertEqual(r["target_import_statement_counts"]["socket"]["quantedge"],0)
        self.assertEqual(r["target_import_statement_counts"]["tarfile"]["tests"],1)
        self.assertEqual(r["indirect_imports_and_execution_reachability"],"UNVERIFIED")
    def test_dynamic_calls_are_not_proof_of_import(self):
        i,d=references(b"import importlib\nimportlib.import_module(name)\n__import__('ssl')\n")
        self.assertEqual(len(i),1)
        self.assertEqual(len(d),2)
    def test_source_inventory_required(self):
        with self.assertRaises(ValueError):
            source_audit({"tests/test_a.py":b"import ssl"})
    def test_scanner_occurrences_are_multisets(self):
        row={"artifact":{"name":"python","version":"3.13.18"},
             "vulnerability":{"id":"CVE-test","severity":"Medium","fix":{"versions":["3.14.1"]}}}
        result=reconcile_scans({"matches":[row,row]},{"matches":[row]})
        self.assertEqual(result["shared_identity_occurrences"],1)
        self.assertEqual(result["alpine_only"][0]["occurrences"],1)
        self.assertEqual(result["scratch_only"],[])
        self.assertTrue(result["missing_findings_are_not_remediation"])
    def test_invalid_report_rejected(self):
        with self.assertRaises(ValueError):
            reconcile_scans({},{"matches":[]})
