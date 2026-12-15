import io
import tarfile
import unittest
from deployment.d13_advisory_payload_scope import payload,compare,validate_signature_status,SOURCE_KEY
from deployment.r7_advisory_scope_review import digest

def archive(name,body):
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w:gz") as t:
        item=tarfile.TarInfo(name)
        item.size=len(body)
        t.addfile(item,io.BytesIO(body))
    return f.getvalue()

class D13ScopeTests(unittest.TestCase):
    def test_relocated_payload_detected(self):
        r=payload(archive("bin/busybox",b"fixture"))
        x=compare(r,[{"path":"/renamed","sha256":digest(b"fixture")}])[0]
        self.assertFalse(x["same_path_present"])
        self.assertEqual(x["identical_regular_bytes_at_any_path"],["/renamed"])

    def test_unsafe_archive_path(self):
        with self.assertRaises(ValueError):
            payload(archive("../unsafe",b"fixture"))

    def test_signature_pin(self):
        valid="[GNUPG:] VALIDSIG "+SOURCE_KEY+" 2026-12-15 1 0 4 0 1 10 00 "+SOURCE_KEY
        self.assertEqual(validate_signature_status(valid)["binary_build_authentication"],"UNVERIFIED")
        for bad in (valid.replace(SOURCE_KEY,"A"*40),valid+"\n[GNUPG:] BADSIG A",valid+"\n"+valid):
            with self.assertRaises(ValueError):
                validate_signature_status(bad)
