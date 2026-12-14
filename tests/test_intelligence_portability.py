import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from quantedge.experiment_registry import canonical
from quantedge.intelligence_architecture import SCENARIOS
from quantedge.intelligence_checkpoint import create, advance, snapshot
from quantedge.intelligence_portability import export, verify, verify_bytes, restore, MAX_BYTES

class CheckpointPortabilityTests(unittest.TestCase):
    def test_every_scenario_partial_and_terminal(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for scenario in SCENARIOS:
                db=root/(scenario+".db")
                current=create(db,scenario)
                for cursor in range(11):
                    bundle=root/f"{scenario}-{cursor}.json"
                    receipt=export(db,bundle)
                    sha=receipt["checkpoint_sha256"]
                    self.assertEqual(verify(bundle,sha),current)
                    copy=root/f"{scenario}-{cursor}.db"
                    self.assertEqual(restore(bundle,copy,sha),current)
                    self.assertEqual(snapshot(copy),current)
                    if current["status"]=="PENDING":
                        restored=advance(copy,current["cursor"],current["head"])
                        current=advance(db,current["cursor"],current["head"])
                        self.assertEqual(restored,current)
                    else:
                        with self.assertRaises(PermissionError):
                            advance(copy,current["cursor"],current["head"])
    def test_cancellation_preserved_at_every_prefix(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for cursor in range(10):
                db=root/f"source-{cursor}.db"
                state=create(db,"risk_veto")
                for _ in range(cursor):
                    state=advance(db,state["cursor"],state["head"])
                state=advance(db,state["cursor"],state["head"],cancel=True)
                bundle=root/f"cancel-{cursor}.json"
                sha=export(db,bundle)["checkpoint_sha256"]
                self.assertEqual(restore(bundle,root/f"copy-{cursor}.db",sha),state)
                with self.assertRaises(PermissionError):
                    advance(root/f"copy-{cursor}.db",state["cursor"],state["head"])
    def test_wrong_digest_and_rehashed_tampering(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            db=root/"source.db"
            state=create(db,"nominal")
            advance(db,state["cursor"],state["head"])
            bundle=root/"export.json"
            export(db,bundle)
            with self.assertRaises(ValueError):
                restore(bundle,root/"wrong.db","0"*64)
            self.assertFalse((root/"wrong.db").exists())
            for field,value in (("real_orders",1),("production_admission",True),
                                ("model_calls",False),("head","0"*64),("cursor",0)):
                obj=json.loads(bundle.read_bytes())
                obj["state"][field]=value
                raw=(canonical(obj)+"\n").encode()
                with self.assertRaises(ValueError):
                    verify_bytes(raw,hashlib.sha256(raw).hexdigest())
            obj=json.loads(bundle.read_bytes())
            obj["state"]["events"][0]["reason"]="changed"
            raw=(canonical(obj)+"\n").encode()
            with self.assertRaises(ValueError):
                verify_bytes(raw,hashlib.sha256(raw).hexdigest())
    def test_existing_destinations_unchanged(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            db=root/"source.db"
            create(db,"nominal")
            bundle=root/"export.json"
            sha=export(db,bundle)["checkpoint_sha256"]
            original=bundle.read_bytes()
            with self.assertRaises(FileExistsError):
                export(db,bundle)
            self.assertEqual(bundle.read_bytes(),original)
            existing=root/"existing.db"
            existing.write_bytes(b"sentinel")
            with self.assertRaises(FileExistsError):
                restore(bundle,existing,sha)
            self.assertEqual(existing.read_bytes(),b"sentinel")
    def test_noncanonical_oversized_and_link_rejected(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            db=root/"source.db"
            create(db,"nominal")
            bundle=root/"export.json"
            sha=export(db,bundle)["checkpoint_sha256"]
            link=root/"link.json"
            link.symlink_to(bundle)
            with self.assertRaises(OSError):
                verify(link,sha)
            for raw in (bundle.read_bytes()+b" ",b"x"*(MAX_BYTES+1)):
                with self.assertRaises(ValueError):
                    verify_bytes(raw,hashlib.sha256(raw).hexdigest())
    def test_stale_cursor_after_restore(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            db=root/"source.db"
            before=create(db,"data_gap")
            after=advance(db,before["cursor"],before["head"])
            bundle=root/"export.json"
            sha=export(db,bundle)["checkpoint_sha256"]
            copy=root/"copy.db"
            restore(bundle,copy,sha)
            with self.assertRaises(PermissionError):
                advance(copy,before["cursor"],before["head"])
            self.assertEqual(snapshot(copy),after)
