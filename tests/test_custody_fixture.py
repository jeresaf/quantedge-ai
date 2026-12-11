from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import unittest
from unittest.mock import patch
from deployment.custody_fixture import classic_key

class CustodyFixtureTests(unittest.TestCase):
    def simulate(self,help_text,expected,recipient="age1"+"q"*58):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"key"
            def run(args,**kwargs):
                if args==["age-keygen","-help"]:
                    return subprocess.CompletedProcess(args,0,"",help_text)
                self.assertEqual(args,["age-keygen",*expected,"-o",str(path)])
                path.touch(mode=0o600)
                return subprocess.CompletedProcess(args,0,b"",b"")
            with patch("deployment.custody_fixture.subprocess.run",side_effect=run), \
                 patch("deployment.custody_fixture.subprocess.check_output",return_value=recipient+"\n"):
                return classic_key(path)

    def test_legacy(self):
        self.assertEqual(self.simulate("Options:\n    -o OUTPUT",[]),"age1"+"q"*58)

    def test_hybrid_default(self):
        self.assertEqual(self.simulate("Options:\n    -pq=false   classic X25519",["-pq=false"]),"age1"+"q"*58)

    def test_reject_unexpected_recipient(self):
        with self.assertRaises(ValueError):
            self.simulate("Options:\n    -pq=false   classic X25519",["-pq=false"],"age1pq1"+"q"*1900)
