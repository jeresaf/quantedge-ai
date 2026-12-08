from datetime import date,datetime,timedelta,timezone
from decimal import Decimal as D
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import contextmanager
import json
import unittest

from quantedge.bulk_data import collect
from quantedge.parquet_data import export,summarize,_numeric
from quantedge.stream_data import Journal,capture,ms

# Reuse the synthetic archive fixture; the CI command supplies tests on PYTHONPATH.
from test_market_data import fixture

class OptionalIntegrationTests(unittest.TestCase):
    def test_parquet_roundtrip_and_custody(self):
        import duckdb
        self.assertEqual(duckdb.__version__,"1.4.5")
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"historical";out=Path(tmp)/"parquet"
            start=date(2024,12,31);end=date(2025,1,1)
            self.assertTrue(collect("BTCUSDT","1h",start,end,root,fetch=fixture)["complete"])
            target=export(root,"BTCUSDT","1h",start,end,out)
            self.assertEqual(target,export(root,"BTCUSDT","1h",start,end,out))
            summary=summarize(target)
            self.assertEqual(summary["rows"],48)
            self.assertEqual(summary["min_low"],D(9))
            self.assertEqual(summary["max_high"],D(12))
            with (target/"candles.parquet").open("ab") as f: f.write(b"tamper")
            with self.assertRaises(ValueError): summarize(target)
            with self.assertRaises(ValueError): export(root,"BTCUSDT","1h",start,end,out)

    def test_exact_decimal(self):
        self.assertEqual(_numeric(D("1.123456789012000")),D("1.123456789012"))
        for bad in (D("0.0000000000001"),D("1e26"),D("NaN")):
            with self.assertRaises(ValueError): _numeric(bad)

    def test_capture_reconnect_and_zero_volume(self):
        import websockets
        self.assertEqual(websockets.__version__,"16.0")
        anchor=datetime(2025,1,1,tzinfo=timezone.utc)
        end=ms(anchor)+59999
        payload=json.dumps({"e":"kline","E":end,"s":"BTCUSDT","k":{"s":"BTCUSDT","i":"1m","t":ms(anchor),
            "T":end,"o":"10.00000000","h":"10.00000000","l":"10.00000000","c":"10.00000000",
            "v":"0.00000000","q":"0.00000000","n":0,"V":"0.00000000","Q":"0.00000000","x":True}})
        calls=[]
        class WS:
            def recv(self,timeout): return payload
        @contextmanager
        def connect(uri,**kw):
            calls.append(uri)
            if len(calls)==1: raise OSError("synthetic disconnect")
            yield WS()
        with TemporaryDirectory() as tmp:
            journal=Journal(Path(tmp)/"j.sqlite3","BTCUSDT","1m",anchor)
            r=capture(journal,seconds=10,max_messages=2,connect=connect,clock=lambda:anchor+timedelta(minutes=2))
            self.assertEqual(r["inserted"],1)
            self.assertEqual(r["messages"],2)
            self.assertEqual(len(calls),2)
            self.assertEqual(calls[0],"wss://data-stream.binance.vision:443/ws/btcusdt@kline_1m")
