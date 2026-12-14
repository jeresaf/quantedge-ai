import unittest
from deployment.scratch_loader_review import assess

def fixture():
    p="/usr/local/lib/python3.13/lib-dynload/a.so"
    py="/usr/local/bin/python3.13"
    ssl="/usr/bin/openssl"
    lib="/lib/libc.so"
    dep={"needed":"libc.so","candidate_paths":[lib]}
    native={"path_aliases":{"/lib/loader.so":lib},"native_files":[
        {"path":x,"sha256":"a","interpreter":"/lib/loader.so","dependency_candidates":[dep]}
        for x in (p,py,ssl)]}
    probe={"uid":10001,"network_interfaces":["lo"],"modules":[
        {"path":p,"sha256":"a","returncode":0,"module_file":p,"mapped_paths":[p,lib]}],
        "executables":[{"path":x,"sha256":"a","interpreter":"/lib/loader.so","returncode":0,
                        "output":"libc.so => /lib/loader.so (0x1)"} for x in (py,ssl)]}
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
