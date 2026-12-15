import unittest

from deployment.open_runtime_review import assess

REV="a"*40
A="sha256:"+"b"*64
S="sha256:"+"c"*64

def fixture():
    common={"source_commit":REV,"security_gate":"BLOCKED",
            "release_authorized":False,"production_admission":False}
    row={"id":"CVE-2026-119586","package":"sqlite-libs","version":"fixture"}
    other={"id":"CVE-FIXTURE","package":"python","version":"fixture"}
    combined=dict(common,image_id=A,findings=[dict(row,observations=[{"severity":"HIGH"}]),
                    dict(other,observations=[{"severity":"MEDIUM"}])],finding_count=2,
                  blocking_occurrences=1,distinct_blocking_ids=[row["id"]])
    components=dict(common,source_image_id=A,image_id=S,waivers=0,unattributed_native_count=1,
                    inherited_blockers=[dict(row,waived=False,matched_paths=[])])
    stdlib=dict(common,source_image_id=A,image_id=S,waivers=0,
                scanner_comparison={"scratch_observations":[other],"scratch_occurrences":1})
    summary=dict(common,alpine_image_id=A,scratch_image_id=S,verified_fixes=0,verified_not_affected=0,
                 combined_alpine_findings=2,blocking_occurrences=1,blocking_ids=[row["id"]],
                 scratch_grype_matches=1,scratch_unattributed_native_count=1)
    return combined,components,stdlib,summary

class OpenRuntimeReviewTests(unittest.TestCase):
    def test_disappeared_blocker_remains_open(self):
        r=assess(*fixture(),REV)
        self.assertEqual(r["review_rows"],2)
        self.assertEqual(r["inherited_blockers"],1)
        self.assertEqual(r["rows"][0]["scratch_observation_count"],0)
        self.assertTrue(r["rows"][0]["inherited_blocker"])
        self.assertTrue(all(x["disposition"]=="OPEN_UNVERIFIED" for x in r["rows"]))
        self.assertEqual(r["waivers"],0)
        self.assertFalse(r["release_authorized"])

    def test_scratch_only_observation_is_retained(self):
        rows=fixture()
        rows[2]["scanner_comparison"]["scratch_observations"].append(
            {"id":"CVE-NEW","package":"other","version":"fixture"})
        rows[2]["scanner_comparison"]["scratch_occurrences"]=2
        rows[3]["scratch_grype_matches"]=2
        self.assertEqual(assess(*rows,REV)["review_rows"],3)

    def test_reject_inconsistent_evidence(self):
        for index,field,value in ((0,"source_commit","d"*40),(1,"inherited_blockers",[]),
                                  (2,"waivers",1),(3,"scratch_grype_matches",0),
                                  (3,"verified_fixes",1),(3,"release_authorized",True)):
            with self.subTest(field=field):
                rows=fixture()
                rows[index][field]=value
                with self.assertRaises(ValueError):
                    assess(*rows,REV)
