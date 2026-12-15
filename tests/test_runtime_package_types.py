import unittest
from deployment.release_inventory import build

class RuntimePackageTypes(unittest.TestCase):
    def test_apk_and_deb_package_identity(self):
        for kind, prefix in (("apk","pkg:apk/alpine/"),("deb","pkg:deb/debian/")):
            with self.subTest(kind=kind):
                sbom, evidence = build("a"*40,"python@sha256:"+"b"*64,
                    "sha256:"+"c"*64,"openssl\t3.0\tx86_64\n",[],
                    "2026-12-14T00:00:00Z",kind)
                self.assertTrue(sbom["packages"][0]["externalRefs"][0]["referenceLocator"].startswith(prefix))
                self.assertFalse(evidence["production_admission"])

    def test_unknown_package_type_rejected(self):
        with self.assertRaises(ValueError):
            build("a"*40,"python@sha256:"+"b"*64,"sha256:"+"c"*64,
                  "openssl\t3.0\tx86_64\n",[],"2026-12-14T00:00:00Z","unknown")
