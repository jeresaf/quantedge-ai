from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import unittest
from quantedge import phase15_report as p
from quantedge.experiment_registry import canonical

class Phase15ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet=p.qualification()
    def test_inventory_and_cross_links(self):
        r=self.packet
        self.assertEqual(len(r["linked_notice_checks"]),5)
        self.assertEqual([x["scenario"] for x in r["linked_notice_checks"]],["nominal"]*4+["missing_input"])
        for link in r["linked_notice_checks"]:
            self.assertEqual(link["accounting"]["abstract_cost"],4)
            self.assertFalse(link["accounting"]["fill_created"])
            self.assertEqual(len(link["feature_sha256"]),2)
            self.assertTrue(link["independent_abstract_case"])
        self.assertEqual(r["components"]["temporal"]["fold_count"],5)
    def test_all_authority_remains_closed(self):
        p.authority(self.packet)
        self.assertEqual(len(self.packet["protocol_review"]["missing_references"]),12)
        self.assertFalse(self.packet["holdout_release_authorized"])
        self.assertTrue(all(self.packet["guards"].values()))
        self.assertEqual(self.packet["scope_conflict"]["disposition"],"UNRESOLVED_REQUIRES_INDEPENDENT_PROTOCOL_REVIEW")
    def test_feature_link_substitution_rejected(self):
        features=deepcopy(self.packet["components"]["point_in_time"])
        row=next(r for r in features["features"] if r["decision_hour"]==2 and r["series"]=="fixture-a" and r["window"]==2)
        row["sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"feature linkage"):
            p.link_notices(features,self.packet["components"]["event_replays"])
    def test_resealed_replay_counter_rejected(self):
        replays=deepcopy(self.packet["components"]["event_replays"])
        row=replays["nominal"];row["notices_delivered"]=3
        replays["nominal"]=p.sealed({k:v for k,v in row.items() if k!="sha256"})
        with self.assertRaisesRegex(ValueError,"summary mismatch"):
            p.link_notices(self.packet["components"]["point_in_time"],replays)
    def test_reproducible_packet_and_exact_pin(self):
        with TemporaryDirectory() as d:
            path=Path(d)/"packet.json"
            raw=(canonical(self.packet)+"\n").encode()
            path.write_bytes(raw)
            pin=hashlib.sha256(raw).hexdigest()
            self.assertEqual(p.verify(path,pin)["linked_notice_checks"],5)
            with self.assertRaisesRegex(ValueError,"pin mismatch"):p.verify(path,"0"*64)
    def test_resealed_authority_tamper_denied(self):
        with TemporaryDirectory() as d:
            path=Path(d)/"packet.json";row=deepcopy(self.packet);row["research_admission"]=True
            row=p.sealed({k:v for k,v in row.items() if k!="sha256"})
            raw=(canonical(row)+"\n").encode();path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError,"reconstruction"):
                p.verify(path,hashlib.sha256(raw).hexdigest())
    def test_noncanonical_and_symlink_denied(self):
        with TemporaryDirectory() as d:
            path=Path(d)/"packet.json";path.write_text("{} ")
            with self.assertRaises(ValueError):p.read(path)
            link=Path(d)/"link.json";link.symlink_to(path)
            with self.assertRaises(ValueError):p.read(link)
