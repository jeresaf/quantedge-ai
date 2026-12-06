from contextlib import closing
from datetime import date, timedelta
from dataclasses import replace
from decimal import Decimal as D, localcontext
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import json
import sqlite3
import unittest

from quantedge.market_data import ArchiveSpec, parse_archive
from quantedge.bulk_data import collect
from quantedge.research_data import features, export, pins, replay
from test_market_data import fixture


class ResearchDataTests(unittest.TestCase):
    start=date(2024,12,31)
    end=date(2025,1,1)

    def bars(self):
        bars=parse_archive(ArchiveSpec('BTCUSDT','1h',self.start),*fixture(ArchiveSpec('BTCUSDT','1h',self.start)))
        return [replace(b,open=D(10+i),close=D(10+i),high=D(11+i),low=D(9+i)) for i,b in enumerate(bars)]

    def acquire(self,root):
        return collect('BTCUSDT','1h',self.start,self.end,root,fetch=fixture,sleep=lambda _:None)

    def test_manual_values(self):
        rows=list(features(self.bars(),2))
        self.assertIsNone(rows[0]['sma'])
        self.assertIsNone(rows[1]['rsi_simple'])
        self.assertEqual(D(rows[1]['sma']),D('10.5'))
        self.assertEqual(D(rows[1]['atr_simple']),D(2))
        self.assertEqual(D(rows[2]['rsi_simple']),D(100))
        self.assertEqual(D(rows[1]['return_1']),D('.1'))
        with localcontext() as ctx:
            ctx.prec=40
            self.assertLess(abs(D(rows[2]['volatility_population'])-(D('.1')-(D(12)/11-1))/2),D('1e-38'))

    def test_prefix_and_future_perturbation(self):
        b=self.bars()
        original=list(features(b,3))
        self.assertEqual(original[:10],list(features(b[:10],3)))
        b[10]=replace(b[10],high=D(1000),close=D(999))
        self.assertEqual(original[:10],list(features(b,3))[:10])
        self.assertNotEqual(original[10],list(features(b,3))[10])

    def test_warmup_flat_and_decline(self):
        bars=self.bars()
        flat=[replace(b,open=D(10),high=D(11),low=D(9),close=D(10)) for b in bars]
        rows=list(features(flat,3))
        self.assertIsNone(rows[3]['rsi_simple'])
        self.assertEqual(D(rows[3]['volatility_population']),0)
        down=[replace(b,open=D(100-i),close=D(100-i),high=D(101-i),low=D(99-i)) for i,b in enumerate(bars)]
        self.assertEqual(D(list(features(down,3))[3]['rsi_simple']),0)

    def test_invalid_streams(self):
        b=self.bars()
        for stream in (b[:2]+b[3:],b[:2]+b[1:],b[:2]+[replace(b[2],instrument='other')],b[:2]+[replace(b[2],close=D('NaN'))]):
            with self.assertRaises(ValueError): list(features(stream,3))
        for window in (True,1,1001):
            with self.assertRaises(ValueError): list(features(b,window))

    def test_replay_and_atomic_export(self):
        with TemporaryDirectory() as temp:
            root=Path(temp)/'historical';out=Path(temp)/'features'
            self.assertTrue(self.acquire(root)['complete'])
            selected=pins(root,'BTCUSDT','1h',self.start,self.end)
            bars=list(replay(root,'BTCUSDT','1h',selected))
            self.assertEqual(len(bars),48)
            self.assertEqual(bars[23].end_time,bars[24].open_time)
            target=export(root,'BTCUSDT','1h',self.start,self.end,out,3)
            self.assertEqual(target,export(root,'BTCUSDT','1h',self.start,self.end,out,3))
            m=json.loads((target/'manifest.json').read_bytes())
            data=(target/'features.jsonl').read_bytes()
            self.assertEqual(m['features_sha256'],hashlib.sha256(data).hexdigest())
            self.assertEqual(m['rows'],48)
            for bar,line in zip(bars,data.splitlines()):
                self.assertEqual(json.loads(line)['available_at'],bar.end_time.isoformat())
            (target/'features.jsonl').write_bytes(b'tamper')
            with self.assertRaises(ValueError): export(root,'BTCUSDT','1h',self.start,self.end,out,3)

    def test_missing_day_rejected(self):
        with TemporaryDirectory() as temp:
            root=Path(temp)/'historical';out=Path(temp)/'features'
            self.acquire(root)
            with closing(sqlite3.connect(root/'catalog.sqlite3')) as db,db:
                db.execute('DELETE FROM archive_pin WHERE day=?',(self.end.isoformat(),))
            with self.assertRaises(ValueError): export(root,'BTCUSDT','1h',self.start,self.end,out)
            self.assertFalse(out.exists())

    def test_tampered_later_day_no_partial_export(self):
        with TemporaryDirectory() as temp:
            root=Path(temp)/'historical';out=Path(temp)/'features'
            report=self.acquire(root)
            (root/report['days'][1]['dataset_id']/'source.zip').write_bytes(b'bad')
            with self.assertRaises(ValueError): export(root,'BTCUSDT','1h',self.start,self.end,out)
            self.assertEqual(list(out.iterdir()),[])

    def test_context_independence(self):
        bars=self.bars()
        with localcontext() as ctx:
            ctx.prec=7
            a=list(features(bars,3))
        with localcontext() as ctx:
            ctx.prec=25
            self.assertEqual(a,list(features(bars,3)))

    def test_snapshot_immutable_pin_selection(self):
        with TemporaryDirectory() as temp:
            root=Path(temp);self.acquire(root)
            selected=pins(root,'BTCUSDT','1h',self.start,self.end)
            with closing(sqlite3.connect(root/'catalog.sqlite3')) as db,db:
                db.execute('DELETE FROM archive_pin')
            self.assertEqual(len(list(replay(root,'BTCUSDT','1h',selected))),48)
