from datetime import datetime,timedelta,timezone
from decimal import Decimal as D,localcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
import unittest
from quantedge.portfolio import Portfolio,PortfolioPolicy,stop_size
from quantedge.portfolio_journal import PortfolioJournal
from quantedge.paper_journal import Journal
from quantedge.paper_execution import Policy
from quantedge.quant_math import Costs

START=datetime(2025,1,1,tzinfo=timezone.utc)
def frame(i,btc="100",eth="50",volume="1000"):
    def row(p): return {"open":p,"high":p,"low":p,"close":p,"volume":volume}
    return {"type":"frame","interval":"1h","open_time":(START+timedelta(hours=i)).isoformat(),
            "markets":{"BTCUSDT":row(btc),"ETHUSDT":row(eth)}}
def order(symbol,side,q,limit=None):
    return {"type":"submit","symbol":symbol,"side":side,"quantity":q,"limit":limit}
def policy(**kw): return PortfolioPolicy(costs=Costs(D(0),D(0),D(0)),**kw)

class PortfolioTests(unittest.TestCase):
    def test_shared_reservation_and_golden_accounting(self):
        b=Portfolio(policy());b.apply(frame(0),"f0")
        self.assertEqual(b.apply(order("BTCUSDT","BUY","6"),"b")["result"]["status"],"ACCEPTED")
        self.assertEqual(b.apply(order("ETHUSDT","BUY","9"),"bad")["result"]["reason"],"PORTFOLIO_RISK")
        self.assertEqual(b.apply(order("ETHUSDT","BUY","8"),"e")["result"]["status"],"ACCEPTED")
        self.assertEqual(b.apply(frame(1),"f1")["result"]["fills"],[])
        r=b.apply(frame(2),"f2")
        self.assertEqual(len(r["result"]["fills"]),2);self.assertEqual(D(r["state"]["cash"]),D(9000))
        b.apply(order("BTCUSDT","SELL","6"),"sb");b.apply(order("ETHUSDT","SELL","8"),"se")
        b.apply(frame(3,"110","55"),"f3");r=b.apply(frame(4,"110","55"),"f4")["state"]
        self.assertEqual(D(r["cash"]),D(10100));self.assertEqual(D(r["realized_pnl"]),D(100))
        self.assertEqual(D(r["aggregate_exposure"]),0)
    def test_concentration_and_gap(self):
        b=Portfolio(policy());b.apply(frame(0),"f0")
        self.assertEqual(b.apply(order("BTCUSDT","BUY","7"),"bad")["result"]["reason"],"PORTFOLIO_RISK")
        b.apply(order("BTCUSDT","BUY","6"),"b");b.apply(order("ETHUSDT","BUY","8"),"e")
        b.apply(frame(1),"f1");r=b.apply(frame(2,"101","50"),"f2")
        self.assertEqual(r["result"]["fills"],[])
        self.assertTrue(all(o.status=="CANCELED" for o in b.orders.values()))
    def test_partial_and_no_sale_credit(self):
        b=Portfolio(policy());b.apply(frame(0),"f0")
        b.apply(order("BTCUSDT","BUY","6"),"b");b.apply(frame(1,volume="200"),"f1")
        r=b.apply(frame(2),"f2")
        self.assertEqual(D(r["state"]["positions"]["BTCUSDT"]["quantity"]),2)
        self.assertEqual(b.apply(order("ETHUSDT","BUY","9"),"bad")["result"]["reason"],"PORTFOLIO_RISK")
        b.apply(frame(3),"f3")
        b.apply(order("BTCUSDT","SELL","6"),"sell")
        self.assertEqual(b.apply(order("ETHUSDT","BUY","9"),"bad2")["result"]["reason"],"PORTFOLIO_RISK")
    def test_loss_latch_and_exit(self):
        b=Portfolio(policy());b.apply(frame(0),"f0")
        b.apply(order("BTCUSDT","BUY","6"),"b");b.apply(order("ETHUSDT","BUY","8"),"e")
        b.apply(frame(1),"f1");b.apply(frame(2),"f2")
        r=b.apply(frame(3,"80","40"),"f3")["state"]
        self.assertTrue(r["daily_blocked"]);self.assertFalse(r["weekly_blocked"])
        self.assertEqual(b.apply(order("ETHUSDT","BUY","1"),"bad")["result"]["reason"],"PORTFOLIO_RISK")
        self.assertEqual(b.apply(order("ETHUSDT","SELL","8"),"exit")["result"]["status"],"ACCEPTED")
        b.apply({"type":"suspend"},"stop")
        b.apply(frame(4,"80","40"),"f4");r=b.apply(frame(5,"80","40"),"f5")
        self.assertEqual(D(r["state"]["positions"]["ETHUSDT"]["quantity"]),0)
        self.assertTrue(r["state"]["suspended"])
    def test_incomplete_frame_no_mutation(self):
        b=Portfolio(policy());b.apply(frame(0),"f0");before=b.snapshot()
        bad=frame(1);del bad["markets"]["ETHUSDT"]
        bad2=frame(1);bad2["markets"]["ETHUSDT"]["high"]="1"
        for x in (bad,bad2,frame(2)):
            with self.assertRaises(ValueError): b.apply(x,"bad")
            self.assertEqual(b.snapshot(),before)
    def test_sizing_and_mode(self):
        with self.assertRaises(ValueError): PortfolioPolicy(mode="LIVE")
        with self.assertRaises(ValueError): PortfolioPolicy(aggregate=D(".2"))
        b=Portfolio(policy());b.apply(frame(0),"f0")
        self.assertEqual(stop_size(b,"BTCUSDT",D(90)),D("2.5"))
        self.assertEqual(stop_size(b,"BTCUSDT",D(99)),D(6))
        b.apply(order("ETHUSDT","BUY","12"),"e")
        self.assertEqual(stop_size(b,"BTCUSDT",D(99)),D(4))
        b.apply({"type":"suspend"},"stop")
        self.assertEqual(stop_size(b,"BTCUSDT",D(90)),0)
    def test_replay_and_schema(self):
        with TemporaryDirectory() as t:
            path=Path(t)/"p.sqlite3";j=PortfolioJournal(path,policy())
            r=j.apply("f0",frame(0));j.apply("b",order("BTCUSDT","BUY","5"))
            j.apply("f1",frame(1));j.apply("f2",frame(2));before=j.inspect()
            self.assertEqual(j.apply("f0",frame(0)),r)
            with localcontext() as c:
                c.prec=7;self.assertEqual(PortfolioJournal(path,policy()).inspect(),before)
            with self.assertRaises(ValueError): Journal(path,Policy())
            with self.assertRaises(ValueError): j.apply("f0",frame(0,"99"))
            with closing(j.connect()) as db,db: db.execute("UPDATE paper_event SET result='{}' WHERE seq=1")
            with self.assertRaises(ValueError): j.inspect()
