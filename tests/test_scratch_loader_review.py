import unittest
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from deployment.scratch_loader_probe import observe_loader_targets
from deployment.scratch_loader_review import parse_loader_targets
from deployment.scratch_loader_review import assess

def fixture():
    p="/usr/local/lib/python3.13/lib-dynload/a.so"
    py="/usr/local/bin/python3.13"
    ssl="/usr/bin/openssl"
    lib="/lib/libc.so"
    dep={"needed":"libc.so","candidate_paths":[lib]}
    native={"path_aliases":{"/lib/loader.so":lib},"native_files":[
        {"path":x,"sha256":"a","interpreter":"/lib/loader.so","dependency_candidates":[dep]}
        for x in (p,py,ssl,lib)]}
    probe={"uid":10001,"network_interfaces":["lo"],"modules":[
        {"path":p,"sha256":"a","returncode":0,"module_file":p,"mapped_paths":[p,lib]}],
        "executables":[{"path":x,"sha256":"a","interpreter":"/lib/loader.so","returncode":0,
                        "output":"libc.so => /lib/loader.so (0x1)",
                        "observed_targets":{"/lib/loader.so":{"canonical_path":lib,"sha256":"a"}}} for x in (py,ssl)]}
    return native,probe

class LoaderReviewTests(unittest.TestCase):
    def test_pass(self):
        r=assess(*fixture())
        self.assertEqual(r["status"],"PASS")
        self.assertFalse(r["release_authorized"])
    def test_missing_mapping(self):
        n,p=fixture()
        p["modules"][0]["mapped_paths"]=[]
        self.assertEqual(assess(n,p)["status"],"REQUIRES_REVIEW")
    def test_incomplete_modules(self):
        n,p=fixture()
        p["modules"]=[]
        with self.assertRaises(ValueError):
            assess(n,p)
    def test_wrong_loader_path(self):
        n,p=fixture()
        p["executables"][0]["output"]="libc.so => /other/libc.so (0x1)"
        self.assertEqual(assess(n,p)["status"],"REQUIRES_REVIEW")

    def test_dot_segments_with_verified_target(self):
        n,p=fixture()
        e=p["executables"][0]
        raw="/lib/../lib/libc.so"
        e["output"]="libc.so => "+raw+" (0x1)"
        e["observed_targets"]={raw:{"canonical_path":"/lib/libc.so","sha256":"a"}}
        self.assertEqual(assess(n,p)["status"],"PASS")
        e["observed_targets"][raw]["sha256"]="different"
        self.assertEqual(assess(n,p)["status"],"REQUIRES_REVIEW")

    def test_same_basename_wrong_canonical_path(self):
        n,p=fixture()
        p["executables"][0]["observed_targets"]["/lib/loader.so"]["canonical_path"]="/other/libc.so"
        self.assertEqual(assess(n,p)["status"],"REQUIRES_REVIEW")

    def test_observe_real_files_and_symlinks(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"bin").mkdir()
            (root/"lib").mkdir()
            target=root/"lib"/"libtest.so"
            target.write_bytes(b"fixture")
            (root/"lib"/"alias.so").symlink_to(target)
            raw=str(root/"bin"/".."/"lib"/"alias.so")
            observed=observe_loader_targets("libtest.so => "+raw+" (0x1)")
            self.assertEqual(observed[raw],{"canonical_path":str(target.resolve()),
                                            "sha256":hashlib.sha256(b"fixture").hexdigest()})

    def test_conflicting_loader_names_rejected(self):
        with self.assertRaises(ValueError):
            parse_loader_targets("a.so => /a.so (0x1)\na.so => /other/a.so (0x2)")
