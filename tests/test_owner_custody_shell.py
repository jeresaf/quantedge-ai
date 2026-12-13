"""Shell boundary tests: existing bundles must never trigger network retrieval."""
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

SCRIPT=Path(__file__).resolve().parents[1]/"deployment"/"owner_custody.sh"

@unittest.skipUnless(all(shutil.which(x) for x in ("bash","realpath","timeout","git")), "Linux shell tools required")
class OwnerCustodyShellTests(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.repo=self.root/"repo";self.repo.mkdir()
        subprocess.run(["git","init","-q",str(self.repo)],check=True)
        self.bin=self.root/"bin";self.bin.mkdir()
        self.log=self.root/"calls"
        self.env=dict(os.environ,PATH=str(self.bin)+os.pathsep+os.environ["PATH"],
                      CALL_LOG=str(self.log),VERIFY_EXIT="0")
        self.stub("python", 'printf "python %s\\n" "$*" >> "$CALL_LOG"\nexit "$VERIFY_EXIT"\n')
        self.stub("gh", 'printf "gh %s\\n" "$*" >> "$CALL_LOG"\nexit 29\n')

    def stub(self,name,body):
        p=self.bin/name;p.write_text("#!/bin/sh\n"+body);p.chmod(0o700)

    def invoke(self,out):
        return subprocess.run(["bash",str(SCRIPT),str(out)],cwd=self.repo,env=self.env,
                              capture_output=True,text=True,timeout=10)

    def calls(self):
        return self.log.read_text() if self.log.exists() else ""

    def test_existing_directory_verified_without_network(self):
        out=self.root/"bundle";out.mkdir()
        self.assertEqual(self.invoke(out).returncode,0)
        self.assertEqual(self.calls().splitlines(),
            [f"python -m quantedge.custody_verify {out} --trusted evidence"])

    def test_invalid_existing_bundle_does_not_retry_or_replace(self):
        out=self.root/"bundle";out.mkdir()
        marker=out/"unchanged";marker.write_text("retained")
        self.env["VERIFY_EXIT"]="17"
        self.assertEqual(self.invoke(out).returncode,17)
        self.assertNotIn("gh ",self.calls())
        self.assertEqual(marker.read_text(),"retained")

    def test_file_and_symlink_rejected_before_network(self):
        out=self.root/"file";out.write_text("retained")
        target=self.root/"bundle";target.mkdir()
        link=self.root/"link";link.symlink_to(target,target_is_directory=True)
        for path in (out,str(link)+"/"):
            self.assertNotEqual(self.invoke(path).returncode,0)
        self.assertEqual(self.calls(),"")
        self.assertEqual(out.read_text(),"retained")

    def test_failed_download_leaves_no_destination(self):
        out=self.root/"fresh"
        self.assertEqual(self.invoke(out).returncode,29)
        self.assertIn("gh api",self.calls())
        self.assertNotIn("python ",self.calls())
        self.assertFalse(out.exists())
