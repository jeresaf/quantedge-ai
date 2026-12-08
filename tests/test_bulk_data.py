from contextlib import closing
from datetime import date, datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError, URLError
import sqlite3
import unittest

from quantedge.bulk_data import collect
from test_market_data import fixture


class BulkTests(unittest.TestCase):
    start = date(2024, 12, 31)
    end = date(2025, 1, 1)

    def run_range(self, root, fetch=fixture, **kwargs):
        return collect('BTCUSDT', '1h', self.start, self.end, root,
                       fetch=fetch, sleep=lambda _: None, **kwargs)

    def test_cross_cutover_and_resume(self):
        with TemporaryDirectory() as root:
            calls = []
            def fetch(s):
                calls.append(s.day)
                return fixture(s)
            first = self.run_range(root, fetch)
            second = self.run_range(root, fetch)
            self.assertTrue(first['complete'] and second['complete'])
            self.assertEqual(calls, [self.start, self.end])
            self.assertEqual([x['dataset_id'] for x in first['days']], [x['dataset_id'] for x in second['days']])
            self.assertEqual([x['status'] for x in second['days']], ['REUSED_VERIFIED']*2)

    def test_partial_failure_and_retry_resume(self):
        with TemporaryDirectory() as root:
            calls = []
            def fetch(s):
                calls.append(s.day)
                if s.day == self.end:
                    raise URLError('offline')
                return fixture(s)
            first = self.run_range(root, fetch)
            self.assertFalse(first['complete'])
            self.assertEqual(calls, [self.start, self.end, self.end, self.end])
            retry_calls = []
            def retry(s):
                retry_calls.append(s.day)
                return fixture(s)
            self.assertTrue(self.run_range(root, retry)['complete'])
            self.assertEqual(retry_calls, [self.end])

    def test_no_retry_404(self):
        with TemporaryDirectory() as root:
            calls = []
            def fetch(s):
                calls.append(s.day)
                raise HTTPError(s.url, 404, 'missing', None, None)
            self.assertFalse(self.run_range(root, fetch)['complete'])
            self.assertEqual(calls, [self.start,self.end])

    def test_rate_limit_stops_new_requests(self):
        with TemporaryDirectory() as root:
            calls = []
            def fetch(s):
                calls.append(s.day)
                raise HTTPError(s.url, 429, 'limited', None, None)
            result = self.run_range(root, fetch)
            self.assertFalse(result['complete'])
            self.assertEqual(calls, [self.start])
            self.assertEqual(len(result['days']), 2)

    def test_retry_503(self):
        with TemporaryDirectory() as root:
            calls = []
            def fetch(s):
                calls.append(s.day)
                if calls.count(s.day) == 1:
                    raise HTTPError(s.url, 503, 'busy', None, None)
                return fixture(s)
            self.assertTrue(self.run_range(root, fetch)['complete'])
            self.assertEqual(calls, [self.start]*2+[self.end]*2)

    def test_integrity_failures_not_retried(self):
        with TemporaryDirectory() as root:
            calls = []
            def fetch(s):
                calls.append(s.day)
                a,b = fixture(s)
                return a+b'x',b
            self.assertFalse(self.run_range(root, fetch)['complete'])
            self.assertEqual(calls, [self.start,self.end])

    def test_tamper_detected_without_refetch(self):
        for filename in ('source.zip', 'source.CHECKSUM', 'candles.jsonl', 'manifest.json'):
            with self.subTest(filename=filename), TemporaryDirectory() as root:
                first = self.run_range(root)
                (Path(root)/first['days'][0]['dataset_id']/filename).write_bytes(b'tampered')
                def forbidden(s):
                    self.fail('Pinned day must not be refetched')
                second = self.run_range(root, forbidden)
                self.assertFalse(second['complete'])
                self.assertEqual(second['days'][0]['status'], 'FAILED')
                self.assertEqual(second['days'][1]['status'], 'REUSED_VERIFIED')

    def test_invalid_pin_detected(self):
        with TemporaryDirectory() as root:
            self.run_range(root)
            with closing(sqlite3.connect(Path(root)/'catalog.sqlite3')) as db,db:
                db.execute('UPDATE archive_pin SET dataset_id=? WHERE day=?', ('../escape',self.start.isoformat()))
            self.assertFalse(self.run_range(root)['complete'])

    def test_invalid_ranges(self):
        with TemporaryDirectory() as root:
            for start,end in ((self.end,self.start),(date(2017,1,1),date(2028,1,1)),
                              (self.start,datetime.now(timezone.utc).date())):
                with self.subTest(start=start,end=end), self.assertRaises(ValueError):
                    collect('BTCUSDT','1h',start,end,root,fetch=fixture)
            for attempts in (0,6,True):
                with self.assertRaises(ValueError):
                    self.run_range(root,attempts=attempts)
