from datetime import date,datetime,timedelta,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from io import BytesIO
from zipfile import ZipFile
from hashlib import sha256
from dataclasses import replace
from decimal import Decimal as D
import unittest
from quantedge.monthly_data import Month,collect,selection,replay,verify
from quantedge.predictive import examples,split,fit,evaluate,registered,registered_segments
from quantedge.experiment_registry import Registry

def fixture(spec,change=lambda x:x):
    start=int(datetime.combine(spec.day,datetime.min.time(),tzinfo=timezone.utc).timestamp())*spec.unit
    step=3600*spec.unit
    rows=[]
    for i in range(spec.days*24):
        price=str(100+(i%17))
        rows.append([str(start+i*step),price,price,price,price,"3",str(start+(i+1)*step-1),"330","2","1","110","0"])
    out=BytesIO()
    with ZipFile(out,"w") as z: z.writestr(spec.filename[:-4]+".csv","\n".join(",".join(r) for r in change(rows)))
    raw=out.getvalue()
    return raw,(sha256(raw).hexdigest()+"  "+spec.filename+"\n").encode()

class MonthlyTests(unittest.TestCase):
    def test_coverage_and_resume(self):
        with TemporaryDirectory() as t:
            root=Path(t);a=date(2024,12,1);b=date(2025,1,1)
            result=collect(root,"BTCUSDT","1h",a,b,fetch=fixture)
            again=collect(root,"BTCUSDT","1h",a,b,fetch=lambda _:self.fail("unexpected refetch"))
            self.assertEqual([r["dataset_id"] for r in result],[r["dataset_id"] for r in again])
            pins=selection(root,"BTCUSDT","1h",a,b)
            bars=tuple(replay(root,"BTCUSDT","1h",pins))
            self.assertEqual(len(bars),1488)
            self.assertEqual(bars[743].end_time,bars[744].open_time)
            (root/result[0]["dataset_id"]/"source.zip").write_bytes(b"tampered")
            with self.assertRaises(ValueError): tuple(replay(root,"BTCUSDT","1h",pins))
    def test_missing_rows_and_leap_month(self):
        with TemporaryDirectory() as t:
            a=date(2024,2,1)
            with self.assertRaises(ValueError): collect(t,"ETHUSDT","1h",a,a,fetch=lambda s:fixture(s,lambda rows:rows[:-1]))
            result=collect(t,"ETHUSDT","1h",a,a,fetch=fixture)
            self.assertEqual(len(verify(t,Month("ETHUSDT","1h",a),result[0]["dataset_id"])),696)
    def test_invalid_month(self):
        with self.assertRaises(ValueError): Month("BTCUSDT","1h",date(2024,1,2))
        with self.assertRaises(ValueError): Month("BTCUSDT","1m",date(2024,1,1))

class PredictiveTests(unittest.TestCase):
    def test_chronological_and_training_invariance(self):
        with TemporaryDirectory() as t:
            a=date(2024,12,1);b=date(2025,1,1)
            collect(t,"BTCUSDT","1h",a,b,fetch=fixture)
            bars=tuple(replay(t,"BTCUSDT","1h",selection(t,"BTCUSDT","1h",a,b)))
            boundary=datetime(2025,1,1,tzinfo=timezone.utc)
            rows=tuple(examples(bars));train,test=split(rows,boundary)
            self.assertLess(train[-1].label_end,boundary)
            self.assertGreaterEqual(test[0].available,boundary)
            model=fit(train)
            changed=tuple(replace(x,open=D(999),close=D(999),high=D(999),low=D(999)) if x.open_time>=boundary else x for x in bars)
            train2,_=split(tuple(examples(changed)),boundary)
            self.assertEqual(model,fit(train2))
            result=evaluate(bars,boundary)
            self.assertEqual(result["promotion"],"BLOCKED")
            self.assertGreater(result["purged_rows"],0)
    def test_registered_and_holdout(self):
        with TemporaryDirectory() as t:
            root=Path(t);a=date(2024,12,1);b=date(2025,1,1)
            collect(root,"BTCUSDT","1h",a,b,fetch=fixture)
            reg=Registry(root/"reg.sqlite3")
            r=registered(root,"BTCUSDT",a,b,b,date(2025,2,1),date(2025,3,31),reg)
            self.assertFalse(r["holdout_accessed"])
            self.assertEqual(reg.inspect(r["campaign_id"])["status"],"COMPLETE")
            with self.assertRaises(ValueError): registered(root,"BTCUSDT",a,b,b,date(2025,2,1),date(2025,3,31),reg)

    def test_explicit_gap_and_feature_reset(self):
        with TemporaryDirectory() as t:
            root=Path(t);a=date(2024,10,1);b=date(2024,12,1)
            collect(root,"BTCUSDT","1h",a,a,fetch=fixture)
            collect(root,"BTCUSDT","1h",b,b,fetch=fixture)
            reg=Registry(root/"reg.sqlite3")
            segments=((a,a),(b,b))
            with self.assertRaisesRegex(ValueError,"unexplained"):
                registered_segments(root,"BTCUSDT",segments,(),b,date(2025,1,1),date(2025,2,1),reg)
            r=registered_segments(root,"BTCUSDT",segments,({"month":"2024-11-01","reason":"synthetic missing month"},),b,date(2025,1,1),date(2025,2,1),reg)
            self.assertEqual(r["coverage"],"SEGMENTED_WITH_EXCLUSIONS")
            self.assertEqual(r["verified_candles"],1488)
            self.assertEqual(r["train_rows"],727)
            self.assertEqual(r["test_rows"],727)
