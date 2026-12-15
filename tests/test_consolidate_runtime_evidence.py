import unittest
from deployment.consolidate_runtime_evidence import assess

COMMIT="a"*40
BASE="sha256:"+"b"*64
ALPINE="sha256:"+"c"*64
SCRATCH="sha256:"+"d"*64

def fixture():
    base={"source_commit":COMMIT,"image_id":BASE,"counts":{}}
    alpine={**base,"image_id":ALPINE}
    combined={**alpine,"security_gate":"BLOCKED","finding_count":19,
              "blocking_occurrences":10,"distinct_blocking_ids":["CVE-test"]}
    scratch={"image_id":SCRATCH,"source_image_id":ALPINE,"source_blockers_inherited":True,
             "experiment_status":"SIGNED_SERVICE_AND_REGRESSION_PASSED_SECURITY_UNVERIFIED"}
    migration={"source_commit":COMMIT,"baseline_image_id":BASE,"scratch_image_id":SCRATCH,"status":"PASS"}
    work={"source_commit":COMMIT,"image_id":SCRATCH,"status":"PASS"}
    return {"baseline":base,"bookworm":dict(base),"alpine":alpine,"combined":combined,
            "remediation":{**alpine,"verified_fixes":0},"applicability":{**alpine,"verified_not_affected":0},
            "inherited":dict(combined),"scratch":scratch,
            "loader":{**work,"source_image_id":ALPINE,"security_gate":"BLOCKED","extension_count":1,"executable_count":2},
            "headless":{**work,"source_image_id":ALPINE,"security_gate":"BLOCKED"},
            "native":{**work,"source_image_id":ALPINE,"security_gate":"BLOCKED","native_count":1,"missing_name_matches":[],"missing_interpreters":[]},
            "components":{**work,"source_image_id":ALPINE,"security_gate":"BLOCKED","files_accounted":1,"unattributed_native_count":1},
            "scan":{"source_blockers_inherited":True,"grype_matches":9,"coverage":"UNVERIFIED"},
            "integrity":{"first_image_id":SCRATCH,"source_image_id":ALPINE,"status":"FILESYSTEM_COMPARISON_PASSED"},
            "deterministic":{"source_image_id":ALPINE,"status":"PAYLOAD_REPRODUCIBLE"},
            "stdlib":{**work,"source_image_id":ALPINE,"security_gate":"BLOCKED","waivers":0,"verified_fixes":0,"verified_not_affected":0,"source_audit":{"source_file_count":1},"scanner_comparison":{"scratch_occurrences":9,"shared_identity_occurrences":9}},
            "workload":dict(work),"custody":{**work,"evidence_sha256":"a"*64},
            "migration":dict(migration),"fencing":dict(migration),"races":dict(migration)}

class ConsolidationTests(unittest.TestCase):
    def test_pass_does_not_authorize(self):
        r=assess(fixture(),COMMIT)
        self.assertEqual(r["operational_status"],"PASS")
        self.assertEqual(r["security_gate"],"BLOCKED")
        self.assertFalse(r["release_authorized"])
    def test_mixed_image_rejected(self):
        d=fixture(); d["migration"]["scratch_image_id"]=BASE
        with self.assertRaises(ValueError):
            assess(d,COMMIT)
    def test_mixed_commit_rejected(self):
        d=fixture(); d["races"]["source_commit"]="b"*40
        with self.assertRaises(ValueError):
            assess(d,COMMIT)
    def test_inherited_blockers_mismatch_rejected(self):
        d=fixture(); d["inherited"]["blocking_occurrences"]=0
        with self.assertRaises(ValueError):
            assess(d,COMMIT)
    def test_negative_experiment_not_promoted(self):
        d=fixture(); d["deterministic"]["status"]="BUILD_REJECTED"
        self.assertEqual(assess(d,COMMIT)["operational_status"],"REQUIRES_REVIEW")

    def test_recovered_digest_cannot_be_replaced_by_artifact_map(self):
        d=fixture(); d["custody"]["evidence_sha256"]={"loss-recovery.json":"a"*64}
        with self.assertRaises(ValueError):
            assess(d,COMMIT)
    def test_stdlib_count_mismatch_rejected(self):
        d=fixture(); d["stdlib"]["scanner_comparison"]["scratch_occurrences"]=8
        with self.assertRaises(ValueError):
            assess(d,COMMIT)
    def test_stdlib_waiver_rejected(self):
        d=fixture(); d["stdlib"]["waivers"]=1
        with self.assertRaises(ValueError):
            assess(d,COMMIT)
