from base64 import b64encode
from hashlib import sha1,sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from deployment.history_inventory import ADJACENT
from deployment.history_revision_review import capture,decode_source

class RevisionReviewTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.raw=b"name: fixture\njobs: {}\n"
        self.path=".github/workflows/"+ADJACENT[0]
        self.record={"type":"file","path":self.path,"encoding":"base64","size":len(self.raw),
                     "sha":sha1(b"blob "+str(len(self.raw)).encode()+b"\x00"+self.raw).hexdigest(),
                     "content":b64encode(self.raw).decode()}
        self.rows=[{"path":n,"workflow_id":i+1,"runs":[]} for i,n in enumerate(ADJACENT)]
        self.rows[0]["runs"]=[{"id":1,"run_attempt":a,"head_sha":"a"*40,"event":"pull_request",
                              "status":"completed","conclusion":"success"} for a in (1,2)]

    def jobs(self,path):
        return {"total_count":1,"jobs":[{"id":8,"name":"fixture","status":"completed","conclusion":"success","steps":[]}]}

    def test_git_blob_validation(self):
        self.assertEqual(decode_source(self.record,self.path),self.raw)
        with self.assertRaises(ValueError):decode_source(dict(self.record,sha="b"*40),self.path)
        with self.assertRaises(ValueError):decode_source(dict(self.record,size=1),self.path)

    def test_shared_head_capture_is_not_execution_proof(self):
        calls=[]
        def source(path,ref):
            calls.append((path,ref));return self.record
        out=self.root/"out"
        r=capture(out,self.rows,self.jobs,source)
        self.assertEqual(len(calls),1)
        self.assertEqual(len(r["attempts"]),2)
        self.assertEqual(r["source_revisions_retained"],1)
        self.assertTrue(all(x["execution_revision"]=="UNVERIFIED" and x["economic_evaluation_count"] is None for x in r["attempts"]))
        self.assertEqual((out/"blobs"/(sha256(self.raw).hexdigest()+".yml")).read_bytes(),self.raw)
        self.assertEqual(r["promotion"],"BLOCKED")

    def test_unavailable_source_remains_unresolved(self):
        r=capture(self.root/"out",self.rows,self.jobs,lambda *_:None)
        self.assertEqual(r["source_revisions_unresolved"],1)
        self.assertIsNone(r["attempts"][0]["source_sha256"])

    def test_duplicate_attempt_rejected(self):
        self.rows[0]["runs"].append(self.rows[0]["runs"][0])
        with self.assertRaises(ValueError):capture(self.root/"out",self.rows,self.jobs,lambda *_:self.record)
