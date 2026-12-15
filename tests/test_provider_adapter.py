import unittest
from unittest.mock import patch
from quantedge.provider_adapter import configuration, validate_configuration, rehearse_adapter, qualification
from quantedge.intelligence_providers import encode
from quantedge.provider_readiness import state
from quantedge.experiment_registry import digest

class ProviderAdapterTests(unittest.TestCase):
    def test_configuration(self):
        c=configuration()
        self.assertEqual(validate_configuration(encode(c),c["sha256"]),c)
        self.assertIsNone(c["endpoint"])
        self.assertIsNone(c["credential_reference"])
        self.assertEqual(c["external_calls_ceiling"],0)

    def test_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual((r["accepted"],r["denied"],len(r["cases"])),(3,22,25))
        self.assertEqual(r["model_calls"],0)
        self.assertFalse(r["provider_connected"])

    def test_denied_configuration_never_selects_adapter(self):
        c=configuration()
        bad=dict(c,external_calls_ceiling=1)
        bad["sha256"]=digest({k:v for k,v in bad.items() if k!="sha256"})
        with patch("quantedge.provider_adapter.select_provider") as select:
            for raw,sha in ((encode(bad),c["sha256"]),(encode(bad),bad["sha256"]),
                            (encode(c),"0"*64)):
                with self.assertRaises(PermissionError):
                    rehearse_adapter(raw,sha,state("nominal"),"SUPERVISOR")
            select.assert_not_called()

    def test_unrouted_role_never_selects_adapter(self):
        c=configuration()
        with patch("quantedge.provider_adapter.select_provider") as select:
            with self.assertRaises(PermissionError):
                rehearse_adapter(encode(c),c["sha256"],state("data_gap"),"EXECUTION")
            select.assert_not_called()

    def test_invalid_response_denied(self):
        c=configuration()
        with patch("quantedge.provider_adapter.select_provider") as select:
            select.return_value.complete.return_value=b"{}"
            with self.assertRaises(ValueError):
                rehearse_adapter(encode(c),c["sha256"],state("nominal"),"SUPERVISOR")
