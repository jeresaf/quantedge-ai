from datetime import datetime,timedelta,timezone
from decimal import Decimal as D,localcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
import unittest
from quantedge.paper_execution import Book,Policy
from quantedge.paper_journal import Journal
from quantedge.quant_math import Costs

START=datetime(2025,1,1,tzinfo=timezone.utc)
def bar(i,price="100",volume="1000"):
    return {"type":"bar","symbol":"BTCUSDT","interval":"1h","open_time":(START+timedelta(hours=i)).isoformat(),
            "open":price,"high":price,"low":price,"close":price,"volume":volume}
def order(side,quantity,limit=None):
    return {"type":"submit","side":side,"quantity":quantity,"limit":limit}
def policy(**kwargs):
    return Policy(costs=Costs(D(0),D(0),D(0)),**kwargs)

class PaperTests(unittest.TestCase):
    def test_delayed_fill_and_golden_accounting(self):
        b=Book(policy());b.apply(bar(0),"b0")
        b.apply(order("BUY","5"),"buy")
        self.assertIsNone(b.apply(bar(1),"b1")["result"]["fill"])
        self.assertEqual(b.apply(bar(2),"b2")["result"]["fill"]["quantity"],"5.00000000")
        b.apply(order("SELL","5"),"sell")
        b.apply(bar(3,"110"),"b3");r=b.apply(bar(4,"110"),"b4")["state"]
        self.assertEqual(D(r["cash"]),D(10050));self.assertEqual(D(r["realized_pnl"]),D(50))
        self.assertEqual(D(r["basis"]),0);self.assertEqual(D(r["quantity"]),0)
    def test_partial_uses_previous_volume_and_cancel(self):
        b=Book(policy());b.apply(bar(0),"b0");b.apply(order("BUY","5"),"buy")
        b.apply(bar(1,volume="200"),"b1")
        r=b.apply(bar(2,volume="9999"),"b2")
        self.assertEqual(D(r["result"]["fill"]["quantity"]),D(2))
        self.assertEqual(r["state"]["order"]["status"],"PARTIAL")
        self.assertEqual(b.apply({"type":"cancel","order_id":"buy"},"cancel")["result"]["status"],"CANCELED")
        self.assertIsNone(b.apply(bar(3),"b3")["result"]["fill"])
    def test_limit_and_gap_risk(self):
        b=Book(policy());b.apply(bar(0),"b0");b.apply(order("BUY","5","99"),"buy")
        b.apply(bar(1),"b1");self.assertIsNone(b.apply(bar(2),"b2")["result"]["fill"])
        self.assertEqual(D(b.apply(bar(3,"98"),"b3")["state"]["quantity"]),5)
        b=Book(policy());b.apply(bar(0),"b0");b.apply(order("BUY","10"),"buy")
        b.apply(bar(1),"b1")
        self.assertEqual(b.apply(bar(2,"101"),"b2")["state"]["order"]["status"],"CANCELED")
    def test_policy_and_suspension(self):
        with self.assertRaises(ValueError): Policy(mode="LIVE")
        with self.assertRaises(ValueError): Policy(allocation=D(".2"))
        b=Book(policy());self.assertEqual(b.apply(order("BUY","1"),"early")["result"]["reason"],"NO_MARK")
        b.apply(bar(0),"b0")
        self.assertEqual(b.apply(order("SELL","1"),"short")["result"]["reason"],"INSUFFICIENT_POSITION")
        self.assertEqual(b.apply(order("BUY","11"),"excess")["result"]["reason"],"CASH_OR_EXPOSURE")
        b.apply(order("BUY","5"),"buy");b.apply({"type":"suspend"},"stop")
        self.assertEqual(b.order.status,"CANCELED")
        self.assertEqual(b.apply(order("BUY","1"),"again")["result"]["reason"],"SUSPENDED")
    def test_drawdown_and_exit(self):
        b=Book(policy(max_drawdown=D(".01")));b.apply(bar(0),"b0");b.apply(order("BUY","10"),"buy")
        b.apply(bar(1),"b1");b.apply(bar(2),"b2");r=b.apply(bar(3,"50"),"b3")
        self.assertTrue(r["state"]["suspended"])
        self.assertEqual(b.apply(order("SELL","10"),"exit")["result"]["status"],"ACCEPTED")
        b.apply(bar(4,"50"),"b4");self.assertEqual(D(b.apply(bar(5,"50"),"b5")["state"]["quantity"]),0)
    def test_fees_and_partial_basis(self):
        b=Book(Policy(costs=Costs(D(10),D(0),D(0))))
        b.apply(bar(0),"b0");b.apply(order("BUY","5"),"buy");b.apply(bar(1),"b1");b.apply(bar(2),"b2")
        b.apply(order("SELL","2"),"sell");b.apply(bar(3,"110"),"b3");r=b.apply(bar(4,"110"),"b4")["state"]
        self.assertEqual(D(r["basis"]),D("300.3"));self.assertEqual(D(r["realized_pnl"]),D("19.58"))
        self.assertEqual(D(r["fees_paid"]),D(".72"))
    def test_reject_noncontiguous_and_invalid(self):
        b=Book(policy());b.apply(bar(0),"b0")
        for command in (bar(2),dict(bar(1),symbol="ETHUSDT"),dict(bar(1),high="1"),order("BUY",".1"),{"type":"live"}):
            with self.assertRaises(ValueError): b.apply(command,"bad")
        self.assertEqual(b.last_end,START+timedelta(hours=1))

    def test_daily_and_weekly_latches(self):
        b=Book(policy())
        b.apply(bar(0),"b0");b.apply(order("BUY","10"),"buy")
        b.apply(bar(1),"b1");b.apply(bar(2),"b2")
        r=b.apply(bar(3,"89"),"b3")["state"]
        self.assertTrue(r["daily_blocked"]);self.assertFalse(r["weekly_blocked"])
        self.assertEqual(b.apply(order("BUY","1"),"blocked")["result"]["reason"],"PERIOD_LOSS_LIMIT")
        # Recovery intraday does not unlock; next UTC day does.
        for i in range(4,24): b.apply(bar(i,"89"),"b"+str(i))
        self.assertTrue(b.day_blocked)
        b.apply(bar(24,"89"),"b24")
        self.assertFalse(b.day_blocked)
        self.assertEqual(b.apply(order("BUY","1"),"newday")["result"]["status"],"ACCEPTED")
        b.apply(bar(25,"60"),"b25")
        self.assertTrue(b.week_blocked);self.assertTrue(b.day_blocked)
        self.assertEqual(b.order.status,"CANCELED")
        for i in range(26,120): b.apply(bar(i,"60"),"b"+str(i))
        self.assertTrue(b.week_blocked)
        b.apply(bar(120,"60"),"b120") # Monday 2025-01-06
        self.assertFalse(b.week_blocked);self.assertFalse(b.day_blocked)
    def test_boundary_gap_counted(self):
        b=Book(policy())
        b.apply(bar(0),"b0");b.apply(order("BUY","10"),"buy")
        for i in range(1,24): b.apply(bar(i),"b"+str(i))
        r=b.apply(bar(24,"89"),"b24")["state"]
        self.assertTrue(r["daily_blocked"])
        self.assertEqual(D(r["daily_equity_basis"]),D(10000))
    def test_risk_limits_cannot_increase(self):
        for kw in ({"daily_loss":D(".02")},{"weekly_loss":D(".04")}):
            with self.assertRaises(ValueError): policy(**kw)

class JournalTests(unittest.TestCase):
    def test_resume_idempotence_and_decimal_context(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"j.sqlite3";j=Journal(p,policy());first=j.apply("b0",bar(0))
            j.apply("buy",order("BUY","5"));j.apply("b1",bar(1));j.apply("b2",bar(2))
            old=j.inspect();self.assertEqual(j.apply("b0",bar(0)),first)
            with localcontext() as c:
                c.prec=7
                self.assertEqual(Journal(p,policy()).inspect(),old)
            with self.assertRaises(ValueError): j.apply("b0",bar(0,"101"))
            with self.assertRaises(ValueError): j.apply("gap",bar(5))
            self.assertEqual(j.inspect(),old)
    def test_tamper_and_policy_mismatch(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"j.sqlite3";j=Journal(p,policy());j.apply("b0",bar(0))
            with self.assertRaises(ValueError): Journal(p,policy(allocation=D(".05")))
            with closing(j.connect()) as db,db: db.execute("UPDATE paper_event SET result='{}'")
            with self.assertRaises(ValueError): j.inspect()
            with self.assertRaises(ValueError): j.apply("b1",bar(1))
