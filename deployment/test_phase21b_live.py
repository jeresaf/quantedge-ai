"""Explicit live qualification, not part of tests/ discovery."""
import unittest
from deployment import phase21b_boundary as b

COMMIT="9c732032a0bf21da95e45b2df163842e36a8253a"

class LiveBoundaryTests(unittest.TestCase):
    def test_actual_kernel_fixture(self):
        result=b.qualify(COMMIT)
        self.assertEqual(result["successful_bidirectional_exchanges"],7)
        self.assertEqual(result["kernel_denial_probes"],108)
        self.assertTrue(result["namespace"]["new_network_namespace"])
        self.assertEqual(result["namespace"]["interfaces"],["lo"])
        self.assertFalse(result["host_firewall_qualified"])
        self.assertFalse(result["distinct_os_uid_tested"])
        for r in result["workers"].values():
            self.assertEqual(set(r["denials"].values()),{"EPERM"})
            self.assertEqual(r["capabilities"],{"effective":0,"permitted":0,"inheritable":0,"ambient":0,"bounding":0,"no_new_privs":True})

if __name__=="__main__":unittest.main()
