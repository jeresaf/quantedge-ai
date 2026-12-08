from datetime import datetime,date,timedelta,timezone
from decimal import Decimal as D
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from io import BytesIO
from zipfile import ZipFile
from hashlib import sha256
import unittest
from quantedge.positioning import MetricsDay,Positioning,HEADER,parse,acquire,verify,features
from quantedge.admission import AdmissionBlocked
from quantedge.tree_classifier import compare,fit,predict
from test_multiframe_classifier import bars,observations,START

def fixture(spec,values=None):
    rows=values if values is not None else [(i,100+i) for i in range(0,1441,5)]
    dt=datetime.combine(spec.day,datetime.min.time(),tzinfo=timezone.utc)
    text=",".join(HEADER)+"\n"
    for minute,q in rows:
        text+=",".join(((dt+timedelta(minutes=minute)).strftime("%Y-%m-%d %H:%M:%S"),spec.symbol,str(q),"1000","1","1","1","1"))+"\n"
    out=BytesIO()
    with ZipFile(out,"w") as z:z.writestr(spec.filename[:-4]+".csv",text)
    raw=out.getvalue();return raw,(sha256(raw).hexdigest()+"  "+spec.filename+"\n").encode()

class PositionTests(unittest.TestCase):
    def test_custody_and_missing(self):
        s=MetricsDay("BTCUSDT",date(2024,1,1))
        raw,check=fixture(s)
        self.assertEqual(len(parse(s,raw,check)),289)
        with TemporaryDirectory() as t:
            i,m=acquire(t,s,lambda url,limit:check if url.endswith(".CHECKSUM") else raw)
            self.assertEqual(m["internal_missing_5m_slots"],0)
            self.assertEqual(len(verify(t,s,i)),289)
            (Path(t)/i/"source.zip").write_bytes(b"bad")
            with self.assertRaises(ValueError):verify(t,s,i)
        from quantedge.positioning import describe
        shuffled=fixture(s,[(10,3),(0,1),(5,2)])
        self.assertEqual([r.quantity for r in parse(s,*shuffled)],[D(1),D(2),D(3)])
        self.assertEqual(describe(s,*shuffled)["backward_label_steps"],1)
        self.assertEqual(describe(s,*shuffled)["strict_source_order"],"BLOCKED")
        missing=parse(s,*fixture(s,[(0,""),(10,"1e3")]))
        self.assertIsNone(missing[0].quantity);self.assertEqual(missing[1].quantity,D(1000))
        for bad in ([(0,1),(0,2)],[(1,2)],[(1445,1)],[(0,"NaN")]):
            with self.assertRaises(ValueError):parse(s,*fixture(s,bad))
        with self.assertRaises(AdmissionBlocked):MetricsDay("BTCUSDT",date(2025,2,1))
    def test_asof_exact_lag_and_staleness(self):
        s=MetricsDay("BTCUSDT",date(2024,1,1))
        events=parse(s,*fixture(s,[(0,100),(60,110),(120,120)]))
        r=list(features(bars(5),events))
        self.assertEqual(r[0]["reported_open_interest"],D(100))
        self.assertIsNone(r[0]["reported_quantity_change_1h"])
        self.assertEqual(r[1]["reported_quantity_change_1h"],D(".1"))
        self.assertIsNone(r[3]["reported_open_interest"])
        self.assertEqual(r[:2],list(features(bars(2),events)))
        self.assertEqual(r[:2],list(features(bars(5),events[:2]))[:2])
        with self.assertRaises(ValueError):list(features(bars(5),events+events[-1:]))
        with self.assertRaises(ValueError):list(features(bars(5),tuple(replace(e,symbol="ETHUSDT") for e in events)))

class TreeTests(unittest.TestCase):
    def test_fixed_comparison_and_training_invariance(self):
        rows=observations();boundary=START+timedelta(hours=200)
        r=compare(rows,boundary)
        self.assertEqual(r["purged_rows"],2)
        self.assertGreater(r["metrics"]["depth_two_tree"]["accuracy"],.95)
        self.assertLess(r["metrics"]["depth_two_tree"]["brier"],r["metrics"]["training_prior"]["brier"])
        changed=tuple(replace(x,x=(100.,)*7,y=1-x.y) if x.available>=boundary else x for x in rows)
        self.assertEqual(r["models"],compare(changed,boundary)["models"])
        self.assertEqual(r,compare(rows,boundary))
        self.assertIsNone(r["selection"]);self.assertFalse(r["production_admission"])
    def test_tree_constant_and_invalid_prediction(self):
        rows=tuple(replace(r,x=(0.,)*7) for r in observations())
        model=fit(rows)
        self.assertAlmostEqual(predict(model,(0.,)*7),.5)
        with self.assertRaises(ValueError):predict(model,(float("nan"),)*7)
