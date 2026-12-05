from datetime import date,datetime,timedelta,timezone
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from io import BytesIO
from hashlib import sha256
from decimal import Decimal as D,Context,localcontext
import unittest
from quantedge.funding_data import FundingMonth,parse,acquire,verify,features
from quantedge.market_data import ArchiveSpec,parse_archive
from quantedge.source_expansion import inventory
from test_market_data import fixture

DAY=date(2024,12,1)
START=datetime(2024,12,1,tzinfo=timezone.utc)
def source(spec,rows=None,header="calc_time,funding_interval_hours,last_funding_rate"):
    if rows is None:
        rows=[(int((START+timedelta(hours=i)).timestamp()*1000),8,"-0.0001") for i in (0,8,16)]
    out=BytesIO()
    with ZipFile(out,"w") as z:
        z.writestr(spec.filename[:-4]+".csv",header+"\n"+"\n".join(",".join(map(str,r)) for r in rows))
    raw=out.getvalue()
    return raw,(sha256(raw).hexdigest()+"  "+spec.filename+"\n").encode()

class FundingTests(unittest.TestCase):
    def test_signed_rate_and_custody(self):
        s=FundingMonth("BTCUSDT",DAY);raw,check=source(s)
        self.assertEqual(parse(s,raw,check)[0].rate,D("-.0001"))
        scientific=source(s,[(int(START.timestamp()*1000),8,"-1.25E-5")])
        self.assertEqual(parse(s,*scientific)[0].rate,D("-0.0000125"))
        with TemporaryDirectory() as t:
            def fetch(url,limit):
                return check if url.endswith(".CHECKSUM") else raw
            i,m=acquire(t,s,fetch)
            self.assertEqual(len(verify(t,s,i)),3)
            self.assertEqual(acquire(t,s,fetch)[0],i)
            (Path(t)/i/"source.zip").write_bytes(b"bad")
            with self.assertRaises(ValueError): verify(t,s,i)
    def test_malformed_archives(self):
        s=FundingMonth("BTCUSDT",DAY)
        timestamp=int(START.timestamp()*1000)
        for rows in ([(timestamp,8,"NaN")],[(timestamp,3,".1")],[(timestamp,8,"0.1")]*2,
                     [(timestamp-1,8,"0.1")],[(timestamp,8,"1e-99")],[(timestamp,8,"1e99")],[]):
            with self.assertRaises(ValueError): parse(s,*source(s,rows))
        with self.assertRaises(ValueError): parse(s,*source(s,header="wrong"))
    def test_asof_and_stale(self):
        s=FundingMonth("BTCUSDT",DAY)
        # Event at 00:01 cannot appear at the 01:00 bar end, but can at 02:00.
        ts=int((START+timedelta(minutes=1)).timestamp()*1000)
        events=parse(s,*source(s,[(ts,8,"0.01")]))
        a=ArchiveSpec("BTCUSDT","1h",DAY)
        bars=parse_archive(a,*fixture(a))
        r=list(features(bars,events))
        self.assertIsNone(r[0]["funding_rate"])
        self.assertEqual(r[1]["funding_rate"],D(".01"))
        self.assertIsNone(r[10]["funding_rate"])
        self.assertEqual(r[:5],list(features(bars[:5],events)))
        more=parse(s,*source(s,[(ts,8,"0.01"),(ts+8*3600000,8,"-0.1")]))
        self.assertEqual(r[:8],list(features(bars,more))[:8])
        with localcontext(Context(prec=40)):
            self.assertEqual(r[0]["taker_base_imbalance"],D(2)*bars[0].taker_base_volume/bars[0].volume-1)
        with self.assertRaises(ValueError): list(features(bars[::2],events))
    def test_inventory_preserves_rejections(self):
        def collect(root,symbol,interval,start,end):
            if start==date(2023,3,1): raise ValueError("truncated")
            return ({"dataset_id":"a"*64},)
        r=inventory(None,"BTCUSDT",collector=collect)
        self.assertEqual(r["requested"],48)
        self.assertEqual(r["verified"],47)
        self.assertEqual(r["candles"],34320)
        self.assertEqual(r["strict_continuity"],"BLOCKED")
