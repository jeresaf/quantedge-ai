import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from deployment.r10_consolidated_review import (manifest_entries,read_manifest,zero_authority,final_report,REVISION)
from deployment.r7_advisory_scope_review import Evidence,digest

class R10ConsolidatedTests(unittest.TestCase):
    def test_manifest_normalization(self):
        h="a"*64
        self.assertEqual(manifest_entries((h+"  ./file.json\n").encode()),{"file.json":h})

    def test_manifest_rejections(self):
        h="a"*64
        for name in ("../file","/file","a/../file","a//b"):
            with self.subTest(name=name),self.assertRaises(ValueError):
                manifest_entries((h+"  "+name+"\n").encode())
        with self.assertRaises(ValueError):
            manifest_entries((h+"  file\n"+h+"  ./file\n").encode())

    def test_manifest_inventory_and_digest(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)
            (p/"data").write_bytes(b"fixture")
            raw=(digest(b"fixture")+"  data\n").encode()
            (p/"SHA256SUMS").write_bytes(raw)
            self.assertEqual(read_manifest(Evidence(p),"SHA256SUMS",digest(raw),("data",)),{"data":b"fixture"})
            with self.assertRaises(ValueError):
                read_manifest(Evidence(p),"SHA256SUMS",required=("other",))
            (p/"data").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                read_manifest(Evidence(p),"SHA256SUMS")

    def test_authority_strict(self):
        row=dict(provider_connected=False,credential_loaded=False,research_admission=False,
                 production_admission=False,release_authorized=False,actual_api_spend=0,
                 model_calls=0,economic_evaluations=0,real_orders=0,promotion="BLOCKED")
        zero_authority(row)
        for key,value in (("model_calls",False),("real_orders",1),("release_authorized",True)):
            with self.assertRaises(ValueError):
                zero_authority(dict(row,**{key:value}))

    def test_report_never_promotes(self):
        common=dict(source_commit=REVISION,security_gate="BLOCKED",promotion="BLOCKED",
                    release_authorized=False,research_admission=False,production_admission=False,
                    verified_fixes=0,verified_not_affected=0,waivers=0)
        a=dict(common,status="EVIDENCE_RECONCILED_INDEPENDENT_REVIEW_REQUIRED",blocking_occurrences=10)
        b=dict(common,status="NATIVE_IDENTITIES_RECONCILED_PROVENANCE_UNVERIFIED",native_count=102,
               unattributed_native_count=81)
        r=final_report("a"*40,a,b,{}, {},22)
        self.assertEqual(r["status"],"PASS_OFFLINE_REVIEW_ADMISSION_BLOCKED")
        self.assertFalse(r["release_authorized"])
        with self.assertRaises(ValueError):
            final_report("a"*40,a,b,{}, {},21)
        with self.assertRaises(ValueError):
            final_report("a"*40,a,dict(b,release_authorized=True),{}, {},22)
