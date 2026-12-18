"""Profile isolation and rotation-history regression cases."""
import unittest
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c4_audit as a
from deployment import phase21c5_events as e


class RotationSchema(unittest.TestCase):
    def setUp(self):
        self.x=b.sha(b"old fixture")
        self.y=b.sha(b"new fixture")
        self.gen=e.event(1,"GENESIS",1,self.x,10)
        self.intent=e.event(2,"INTENT",2,self.x,11)
        self.activate=e.event(3,"ACTIVATE",2,self.y,12)

    def test_history_valid(self):
        self.assertEqual(e.history([self.gen,self.intent,self.activate]),self.activate)

    def test_prefix_valid(self):
        self.assertEqual(e.history([self.gen,self.intent]),self.intent)

    def test_profile_isolation(self):
        with self.assertRaises(ValueError):
            a.validator(False)(self.gen)
        with self.assertRaises(ValueError):
            a.validator(True)(o.event(1,"HEARTBEAT",o.CONFIGS["baseline"],10))

    def test_bad_sequence(self):
        with self.assertRaises(ValueError):
            e.event(2,"ACTIVATE",2,self.y,12)

    def test_missing_intent(self):
        with self.assertRaises(ValueError):
            e.history([self.gen,self.activate])

    def test_wrong_intent_binding(self):
        with self.assertRaises(ValueError):
            e.history([self.gen,e.event(2,"INTENT",2,self.y,11)])

    def test_reactivate_identical_binding(self):
        with self.assertRaises(ValueError):
            e.history([self.gen,self.intent,e.event(3,"ACTIVATE",2,self.x,12)])

    def test_reordered_history(self):
        with self.assertRaises(ValueError):
            e.history([self.intent,self.gen,self.activate])

    def test_clock_rollback(self):
        with self.assertRaises(ValueError):
            e.history([self.gen,e.event(2,"INTENT",2,self.x,9)])

    def test_digest_tamper(self):
        with self.assertRaises(ValueError):
            e.validate(dict(self.activate,binding_sha256=self.x))

    def test_extra_secret_field(self):
        with self.assertRaises(ValueError):
            e.validate(dict(self.gen,token="forbidden"))

    def test_bool_integer(self):
        with self.assertRaises(ValueError):
            e.event(True,"GENESIS",1,self.x,10)

    def test_unrelated_generation(self):
        with self.assertRaises(ValueError):
            e.event(2,"INTENT",3,self.x,11)

    def test_zero_digest(self):
        with self.assertRaises(ValueError):
            e.event(1,"GENESIS",1,o.ZERO,10)


if __name__=="__main__":
    unittest.main()
