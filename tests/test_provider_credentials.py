import unittest
from quantedge.provider_credentials import (policy,metadata,transition,inspect_access,qualification,OWNER,WORKER)
from quantedge.experiment_registry import canonical,digest

class ProviderCredentialTests(unittest.TestCase):
    def test_policy(self):
        p=policy()
        self.assertIsNone(p["secret_manager"])
        self.assertIsNone(p["real_credential_reference"])
        self.assertFalse(p["secret_resolution_enabled"])
        self.assertFalse(p["external_network_enabled"])

    def test_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual((len(r["cases"]),r["accepted"],r["denied"]),(15,5,10))
        for row in r["cases"]:
            self.assertFalse(row["audit"]["secret_resolved"])
            self.assertFalse(row["audit"]["credential_loaded"])

    def test_revocation_terminal_and_stale_head(self):
        a=metadata(2)
        revoked=transition(a,OWNER,"revoke",a["sha256"])["metadata"]
        self.assertEqual(revoked,metadata(3))
        self.assertEqual(transition(revoked,OWNER,"register",revoked["sha256"])["metadata"],revoked)
        self.assertEqual(transition(a,OWNER,"revoke",metadata(1)["sha256"])["metadata"],a)

    def test_denied_input_not_echoed(self):
        a=metadata(1)
        marker="FABRICATED_TEST_MARKER_NOT_A_SECRET"
        for result in (transition(a,marker,marker,marker),
                       inspect_access(a,WORKER,marker,1)):
            self.assertEqual(result["status"],"DENY")
            self.assertNotIn(marker,canonical(result))

    def test_rehashed_metadata_and_malformed_generation(self):
        a=metadata(1)
        bad=dict(a,generation=2)
        bad["sha256"]=digest({k:v for k,v in bad.items() if k!="sha256"})
        with self.assertRaises(PermissionError):
            inspect_access(bad,OWNER,"inspect_metadata",2)
        with self.assertRaises(ValueError):
            inspect_access(a,OWNER,"inspect_metadata",True)
