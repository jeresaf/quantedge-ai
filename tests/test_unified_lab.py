from datetime import timedelta
from decimal import Decimal as D
from dataclasses import replace
from random import Random
import unittest
from quantedge.unified_features import Segment,rows,dataset,NAMES
from quantedge.funding_data import Funding
from quantedge.positioning import Positioning
from quantedge.model_lab import compare,reliability
from quantedge.admission import AdmissionBlocked
from test_multiframe_classifier import bars,START

def segment(n=500,offset=0):
    data=bars(n,offset);symbol="BTCUSDT"
    f=tuple(Funding(symbol,b.open_time,8,D(".0008")) for b in data[::8])
    p=tuple(Positioning(symbol,b.open_time,D(100+i),D(1000+i)) for i,b in enumerate(data))
    return Segment(data,f,p)

class UnifiedTests(unittest.TestCase):
    def test_alignment_null_and_prefix(self):
        s=segment(160);r=list(rows(s))
        self.assertEqual(len(r),160);self.assertEqual(len(r[0]["values"]),len(NAMES))
        self.assertEqual(r[0]["values"][7],D(".0001"))
        self.assertIsNone(r[0]["values"][8]);self.assertEqual(r[1]["values"][8],D(".01"))
        self.assertEqual(r[0]["regime"],"WARMUP");self.assertNotEqual(r[24]["regime"],"WARMUP")
        short=Segment(s.bars[:100],tuple(f for f in s.funding if f.event_time<s.bars[99].end_time),s.positioning[:100])
        self.assertEqual(r[:100],list(rows(short)))
        empty=tuple(rows(Segment(s.bars,(),())))
        self.assertTrue(all(x["values"][7:9]==(None,None) for x in empty))
        self.assertEqual(len(dataset((Segment(s.bars,(),()),))["examples"]),0)
    def test_segment_no_bridge_and_reject_mixed(self):
        a=segment(160);b=segment(160,200)
        d=dataset((a,b));self.assertEqual(len(d["coverage"]),2)
        self.assertEqual(len(d["rows"]),320)
        self.assertTrue(all(r["label_end"]<a.bars[-1].end_time or r["available"]>=b.bars[0].open_time+timedelta(hours=72) for r in d["examples"]))
        with self.assertRaises(ValueError):dataset((a,segment(160,160)))
        with self.assertRaises(ValueError):list(rows(replace(a,funding=(replace(a.funding[0],symbol="ETHUSDT"),))))
        with self.assertRaises(ValueError):list(rows(replace(a,positioning=(replace(a.positioning[0],label_time=a.bars[-1].end_time),))))
    def test_reliability_known_answer(self):
        r=reliability([0,1,1,0],[.1,.9,.8,.2])
        self.assertEqual(sum(b["count"] for b in r["bins"]),4)
        self.assertAlmostEqual(r["ece_descriptive"],.15)

def fixture():
    # Deliberate synthetic signal, not an estimate of any market.
    rng=Random(61);result=[]
    for i in range(600):
        t=START+timedelta(hours=i)
        x=tuple(float(rng.randrange(-3,4)) for _ in NAMES)
        result.append({"available":t,"label_end":t+timedelta(hours=2),"x":x,"y":int(x[0]+x[7]>0),
                       "regime":("UPTREND","RANGING","DOWNTREND")[i%3]})
    return tuple(result)

class ComparativeTests(unittest.TestCase):
    def test_fixed_family_and_purge(self):
        rr=fixture();bounds=((START+timedelta(hours=200),START+timedelta(hours=400)),(START+timedelta(hours=400),START+timedelta(hours=600)))
        report=compare(rr,bounds)
        self.assertEqual(report["model_fits"],20);self.assertIsNone(report["selection"])
        self.assertFalse(report["production_admission"])
        for fold in report["folds"]:
            self.assertEqual(fold["test_rows"],198)
            self.assertEqual(fold["purged_before"],2)
            self.assertEqual(fold["purged_at_end"],2)
            self.assertEqual(len(fold["variants"]),5)
            for v in fold["variants"].values():
                for m in v["models"].values():
                    self.assertEqual(m["scores"]["overall"]["observations"],198)
                    self.assertEqual(sum(s["observations"] for s in m["scores"]["regimes"].values() if s),198)
                self.assertLessEqual(v["models"]["logistic"]["model"]["gradient_norm"],1e-3)
                self.assertLessEqual(v["models"]["logistic"]["model"]["iterations"],2000)
        changed=tuple(dict(r,y=1-r["y"]) if r["available"]>=bounds[0][0] else r for r in rr)
        other=compare(changed,(bounds[0],))
        for name,v in report["folds"][0]["variants"].items():
            for key,m in v["models"].items():
                self.assertEqual(m["model"],other["folds"][0]["variants"][name]["models"][key]["model"])
        with self.assertRaises(ValueError):compare(rr,(bounds[0],bounds[0]))
