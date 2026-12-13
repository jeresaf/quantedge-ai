import unittest
from deployment.history_custody_review import verify_metadata,adjacent_inventory

class HistoryCustodyTests(unittest.TestCase):
    def setUp(self):
        self.expected={"id":1,"run":2,"sha256":"a"*64}
        self.actual={"id":1,"expired":False,"digest":"sha256:"+"a"*64,"workflow_run":{"id":2}}
    def test_exact_metadata(self):
        self.assertEqual(verify_metadata(self.expected,[self.actual])["id"],1)
    def test_expired_or_wrong_digest(self):
        for changes in ({"expired":True},{"digest":"sha256:"+"b"*64},{"workflow_run":{"id":3}}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                verify_metadata(self.expected,[dict(self.actual,**changes)])
    def test_missing_duplicate(self):
        for rows in ([],[self.actual,self.actual]):
            with self.assertRaises(ValueError):
                verify_metadata(self.expected,rows)
    def test_missing_adjacent_workflows_not_classified(self):
        r=adjacent_inventory(lambda _:{"total_count":0,"workflows":[]})
        self.assertEqual(len(r),5)
        self.assertTrue(all(x["workflow_id"] is None and x["classification"]=="HISTORICAL_REVISION_REVIEW_REQUIRED" for x in r))
