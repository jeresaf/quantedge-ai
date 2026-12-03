from datetime import datetime,timedelta,timezone
from dataclasses import replace
from decimal import Decimal as D
from math import isfinite
import unittest
from quantedge.market_data import Candle
from quantedge.multiframe import features,frames,FEATURE_NAMES
from quantedge.classifier import Observation,examples,split,fit,evaluate,metrics
from quantedge.admission import AdmissionBlocked

START=datetime(2024,1,1,tzinfo=timezone.utc)
def bars(n=200,offset=0):
    rows=[]
    for i in range(offset,offset+n):
        t=START+timedelta(hours=i);p=D(100+i)
        rows.append(Candle("binance:spot:BTCUSDT","1h",t,t+timedelta(hours=1),p,p+2,p-1,p+1,D(10),D(100),2,D(6),D(60)))
    return tuple(rows)

class MultiFrameTests(unittest.TestCase):
    def test_utc_bucket_known_answer(self):
        data=bars(26,2)
        four=list(frames(data,"4h"));day=list(frames(data,"1d"))
        self.assertEqual(len(four),6);self.assertEqual(len(day),0)
        b=four[0];self.assertEqual(b.open_time,START+timedelta(hours=4))
        self.assertEqual((b.open,b.high,b.low,b.close,b.volume,b.trades),(D(104),D(109),D(103),D(108),D(40),8))
        d=list(frames(bars(49),"1d"))
        self.assertEqual(len(d),2);self.assertEqual(d[0].end_time,START+timedelta(days=1))
        self.assertEqual(d[0].volume,D(240))
    def test_no_partial_or_future_features(self):
        data=bars(200);rows=list(features(data))
        self.assertIsNone(rows[2]["source_ends"]["4h"])
        self.assertEqual(rows[3]["source_ends"]["4h"],START+timedelta(hours=4))
        self.assertIsNone(rows[22]["source_ends"]["1d"])
        self.assertEqual(rows[23]["source_ends"]["1d"],START+timedelta(days=1))
        self.assertIsNone(rows[70]["values"][-1]);self.assertIsNotNone(rows[71]["values"][-1])
        for n in (3,23,24,71,100,151):
            self.assertEqual(rows[:n],list(features(data[:n])))
        altered=data[:100]+tuple(replace(b,high=b.high+100,volume=b.volume+10) for b in data[100:])
        self.assertEqual(rows[:100],list(features(altered))[:100])
        self.assertEqual(len(rows[71]["values"]),len(FEATURE_NAMES))
    def test_gap_identity_and_reserved_rejection(self):
        data=bars()
        for bad in (data[:10]+data[11:],data[:10]+(replace(data[10],instrument="binance:spot:ETHUSDT"),)+data[11:],
                    data[:10]+(replace(data[10],taker_base_volume=D(11)),)+data[11:]):
            with self.assertRaises(ValueError): list(features(bad))
        t=datetime(2025,2,1,tzinfo=timezone.utc)
        with self.assertRaises(AdmissionBlocked): list(features((replace(data[0],open_time=t,end_time=t+timedelta(hours=1)),)))
    def test_delayed_labels_and_segment_reset(self):
        data=bars(200);r=list(examples(data))
        self.assertEqual(r[0].available,START+timedelta(hours=72))
        self.assertEqual(r[0].label_end,START+timedelta(hours=74))
        self.assertEqual(r[0].y,1)
        self.assertTrue(all(a.label_end==a.available+timedelta(hours=2) for a in r))
        self.assertEqual(list(examples(data[:120])),r[:len(list(examples(data[:120])))])
        self.assertGreater(list(examples(data[96:]))[0].available,data[96].open_time+timedelta(hours=70))

def observations():
    out=[]
    for i in range(400):
        t=START+timedelta(hours=i)
        x=float(i%10-5)
        out.append(Observation(t,t+timedelta(hours=2),(x,0.,0.,0.,0.,0.,0.),int(x>=0)))
    return tuple(out)

class ClassifierTests(unittest.TestCase):
    def test_training_only_and_baseline_comparison(self):
        rows=observations();boundary=START+timedelta(hours=200)
        train,test,purge=split(rows,boundary);self.assertEqual(purge,2)
        result=evaluate(rows,boundary)
        self.assertLess(result["metrics"]["brier"],result["constant_prior_baseline"]["brier"])
        self.assertGreater(result["metrics"]["accuracy"],.95)
        self.assertFalse(result["production_admission"])
        changed=tuple(replace(r,x=(100.,)*7,y=1-r.y) if r.available>=boundary else r for r in rows)
        self.assertEqual(result["model"],evaluate(changed,boundary)["model"])
        self.assertEqual(result,evaluate(rows,boundary))
    def test_strict_labels_and_clocks(self):
        rows=observations()
        with self.assertRaises(ValueError): fit(tuple(replace(r,y=1) for r in rows))
        with self.assertRaises(ValueError): fit((replace(rows[0],y=True),*rows[1:]))
        with self.assertRaises(ValueError): fit((replace(rows[0],label_end=rows[0].available),*rows[1:]))
        with self.assertRaises(ValueError): fit(tuple(reversed(rows)))
        with self.assertRaises(ValueError): metrics([1],[float("nan")])
        self.assertTrue(isfinite(metrics([1,0],[0.,1.])["log_loss"]))
