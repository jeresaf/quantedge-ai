"""Focused signed fence, root-floor and actual kernel lock contract tests."""
from pathlib import Path
from unittest import mock
import fcntl
import subprocess
import sys
import tempfile
import unittest
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c11_cutover as c

class FenceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.root=Path(cls.tmp.name)
        cls.auth=cls.root/"recovery";cls.auth.mkdir();o.keypair(cls.auth)
        cls.fence=cls.root/"fence";cls.fence.mkdir();o.keypair(cls.fence)
        cls.pub=cls.fence/"public.pem"
        cls.a=c.validate_anchor({"classification":"QE21C11_CUTOVER_ANCHOR_V1",
            "migration_anchor_pin":b.sha(b"migration"),"stage_pin":b.sha(b"stage"),"checkpoint_pin":b.sha(b"checkpoint"),
            "binding_sha256":b.sha(b"binding"),"fence_public_pin":b.sha(cls.pub.read_bytes()),
            "migration_authority_pin":b.sha((cls.auth/"public.pem").read_bytes()),"archive_pin":b.sha(b"archive"),
            "source_uid":c.UIDS["source"],"destination_uid":c.UIDS["destination"]})
        cls.intent=o.signed(cls.auth,c.intent_body(cls.a))
        cls.sign=lambda body:o.signed(cls.fence,body)
        one=cls.sign(c.row_body(cls.a,cls.intent,1,o.ZERO))
        two=cls.sign(c.row_body(cls.a,cls.intent,2,one["sha256"]))
        three=cls.sign(c.row_body(cls.a,cls.intent,3,two["sha256"]))
        cls.rows=[one,two,three]
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def transition(self,rows,phase,expected,floor=None):
        return c.transition_rows(self.a,self.intent,self.pub,type(self).sign,rows,phase,expected,
                                 floor or c.floor_for(rows[-1]))
    def test_signed_exact_chain(self):
        self.assertEqual(c.chain_check(self.a,self.intent,self.pub,self.rows),self.rows[-1])
        for bad in ([self.rows[0],self.rows[2]],list(reversed(self.rows)),[self.rows[0],dict(self.rows[1],phase="DESTINATION_ACTIVE")]):
            with self.assertRaises(ValueError):c.chain_check(self.a,self.intent,self.pub,bad)
    def test_monotonic_cutover(self):
        one,two,three=self.rows
        self.assertEqual(self.transition([one],"DRAINED",one["sha256"]),[one,two])
        self.assertEqual(self.transition([one,two],"DESTINATION_ACTIVE",two["sha256"]),self.rows)
        for rows,target,expected in (([one],"DESTINATION_ACTIVE",one["sha256"]),
                                     ([one,two],"DESTINATION_ACTIVE",one["sha256"]),
                                     (self.rows,"SOURCE_ACTIVE",three["sha256"]),
                                     (self.rows,"DRAINED",one["sha256"])):
            with self.assertRaises(ValueError):self.transition(rows,target,expected)
    def test_exact_replay_and_floor_lag(self):
        one,two,three=self.rows
        self.assertEqual(self.transition([one,two],"DRAINED",one["sha256"],c.floor_for(one)),[one,two])
        self.assertEqual(self.transition(self.rows,"DESTINATION_ACTIVE",two["sha256"],c.floor_for(two)),self.rows)
        with self.assertRaises(ValueError):self.transition([one,two],"DESTINATION_ACTIVE",two["sha256"],c.floor_for(one))
        with self.assertRaises(ValueError):c.floor_exact(one,c.floor_for(three))
        with self.assertRaises(ValueError):c.floor_exact(three,c.floor_for(two))
    def test_intent_scope(self):
        c.c10.checked(self.auth/"public.pem",self.intent,c.INTENT_FIELDS,c.intent_body(self.a))
        bad=o.signed(self.auth,dict(c.intent_body(self.a),epoch_to=2))
        with self.assertRaises(ValueError):c.c10.checked(self.auth/"public.pem",bad,c.INTENT_FIELDS,c.intent_body(self.a))
    def test_atomic_crash_before_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"journal.json";path.write_bytes(b"old")
            script="from deployment.phase21c11_cutover import publish_journal;from pathlib import Path;import sys;publish_journal(Path(sys.argv[1]),b'new',True)"
            r=subprocess.run([sys.executable,"-B","-c",script,str(path)])
            self.assertEqual(r.returncode,97);self.assertEqual(path.read_bytes(),b"old")
            self.assertEqual(path.with_name(".journal.pending").read_bytes(),b"new")
            c.publish_journal(path,b"new");self.assertEqual(path.read_bytes(),b"new")
            self.assertFalse(path.with_name(".journal.pending").exists())
    def test_kernel_shared_exclusive_contention(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"lock";path.touch()
            script="import fcntl,sys; f=open(sys.argv[1],'rb'); fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)"
            with o.locked(path,shared=True):
                r=subprocess.run([sys.executable,"-c",script,str(path)],capture_output=True)
                self.assertNotEqual(r.returncode,0);self.assertIn(b"BlockingIOError",r.stderr)
            self.assertEqual(subprocess.run([sys.executable,"-c",script,str(path)]).returncode,0)
    def test_gate_fails_closed(self):
        with mock.patch.object(c,"config",return_value=(self.a,self.intent,self.pub,{})), tempfile.TemporaryDirectory() as tmp:
            lock=Path(tmp)/"lock";lock.touch()
            with mock.patch.object(c,"lockfile",return_value=lock),mock.patch.object(c,"fence_check",side_effect=ValueError):
                with c.Gate(Path(tmp),"source").admission() as active:self.assertIsNone(active)
            with mock.patch.object(c,"lockfile",return_value=lock),mock.patch.object(c,"fence_check",return_value=self.rows[0]):
                with c.Gate(Path(tmp),"source").admission() as active:self.assertEqual(active,{})
if __name__=="__main__":unittest.main()
