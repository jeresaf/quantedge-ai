"""Strict fixture unit regressions; actual services run independently."""
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c4_audit as a
from deployment import phase21c4_transfer as t
from deployment import phase21c4_qualification as q


class AuditStrict(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.audit = o.Audit.create(self.root / "audit")
        self.cp = self.audit.checkpoint()["sha256"]
        self.tp = b.sha((self.audit.control / "trust.json").read_bytes())

    def event(self, k=1):
        return o.event(k, "HEARTBEAT", o.CONFIGS["baseline"], 1700000000 + k)

    def export(self):
        self.cp = self.audit.publish(self.event(), self.cp)
        dest = self.root / "public"
        self.audit.export(dest, self.cp)
        archive = self.root / "public.zip"
        pin = t.pack(dest, archive, self.tp, self.cp)
        return archive, pin

    def test_good_public_archive(self):
        archive, pin = self.export()
        r = t.receive(archive, self.root / "restored", pin, self.tp, self.cp)
        self.assertEqual(r["signed_records"], 2)
        self.assertFalse(r["production_admission"])
        self.assertEqual(set(zipfile.ZipFile(archive).namelist()), set(t.FILES))

    def test_archive_pin(self):
        archive, pin = self.export()
        dest = self.root / "rejected"
        with self.assertRaises(ValueError):
            t.receive(archive, dest, o.ZERO, self.tp, self.cp)
        self.assertFalse(dest.exists())

    def test_checkpoint_pin(self):
        archive, pin = self.export()
        with self.assertRaises(ValueError):
            t.receive(archive, self.root / "rejected", pin, self.tp, o.ZERO)

    def test_trust_pin(self):
        archive, pin = self.export()
        with self.assertRaises(ValueError):
            t.receive(archive, self.root / "rejected", pin, o.ZERO, self.cp)

    def test_duplicate_file(self):
        archive, pin = self.export()
        with zipfile.ZipFile(archive, "a") as z:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                z.writestr("trust.json", b"duplicate")
        with self.assertRaises(ValueError):
            t.receive(archive, self.root / "rejected", b.sha(archive.read_bytes()), self.tp, self.cp)

    def test_path_traversal(self):
        archive, pin = self.export()
        with zipfile.ZipFile(archive, "a") as z:
            z.writestr("../escape", b"no")
        with self.assertRaises(ValueError):
            t.receive(archive, self.root / "rejected", b.sha(archive.read_bytes()), self.tp, self.cp)
        self.assertFalse((self.root / "escape").exists())

    def test_existing_destination(self):
        archive, pin = self.export()
        dest = self.root / "restored"
        dest.mkdir()
        (dest / "marker").write_text("unchanged")
        with self.assertRaises(ValueError):
            t.receive(archive, dest, pin, self.tp, self.cp)
        self.assertEqual((dest / "marker").read_text(), "unchanged")

    def test_invalid_commit(self):
        with self.assertRaises(ValueError):
            q.verify({}, "bad", o.ZERO, False, self.root / "none")

    def test_unsigned_extra_event_field(self):
        e = dict(self.event(), credential="forbidden")
        with self.assertRaises(ValueError):
            o.validate_event(e)

    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            o.json_strict(b'{"op":"read","op":"append"}\n')

    def test_sink_replay_idempotent(self):
        self.cp = self.audit.publish(self.event(), self.cp)
        same = self.audit.publish(self.event(), self.audit.checkpoint()["previous"])
        self.assertEqual(same, self.cp)
        self.assertEqual(len(self.audit.logs()["sink-a"]), 1)

    def test_signed_chain_tampered(self):
        self.cp = self.audit.publish(self.event(), self.cp)
        p = self.audit.root / "sink-a" / "events.jsonl"
        p.write_bytes(p.read_bytes().replace(b"HEARTBEAT", b"COMMIT"))
        with self.assertRaises(ValueError):
            self.audit.exact(self.cp)


if __name__ == "__main__":
    unittest.main()
