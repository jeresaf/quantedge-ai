import unittest, random
from dataclasses import replace
from datetime import timedelta
from decimal import Decimal as D
from quantedge.core import Spec, fixture
from quantedge import batch, event

class Foundation(unittest.TestCase):
    def setUp(self): self.bars,self.spec=fixture(),Spec()
    def test_parity(self): self.assertEqual(batch.run(self.bars,self.spec),event.run(self.bars,self.spec))
    def test_next_bar(self):
        a=batch.run(self.bars,self.spec)
        self.assertEqual(a.fills[0].time,self.bars[self.spec.slow].time)
        self.assertEqual(a.fills[0].price,self.bars[self.spec.slow].open*D('1.0005'))
    def test_cash(self):
        a=batch.run(self.bars,self.spec)
        self.assertTrue(all(f.cash_after>=0 for f in a.fills))
        self.assertEqual(a.equity,a.cash+a.quantity*self.bars[-1].close)
    def test_budget(self):
        for f in batch.run(self.bars,self.spec).fills:
            if f.side=='BUY': self.assertLessEqual(f.quantity*f.price+f.fee,D(1000))
    def test_costs(self):
        a=batch.run(self.bars,self.spec)
        b=batch.run(self.bars,replace(self.spec,fee_bps=D(0),slippage_bps=D(0)))
        self.assertLess(a.equity,b.equity)
        self.assertTrue(all(f.fee>0 for f in a.fills))
    def test_live_denied(self):
        for engine in (batch,event):
            with self.assertRaises(ValueError): engine.run(self.bars,replace(self.spec,mode='LIVE'))
    def test_invalid_limits(self):
        for change in ({'allocation':D('.11')},{'fee_bps':D('-1')},{'cash':D('NaN')},{'fast':4},{'slow':True}):
            with self.subTest(change=change),self.assertRaises(ValueError): batch.run(self.bars,replace(self.spec,**change))
    def test_gap(self):
        with self.assertRaises(ValueError): event.run(self.bars[:5]+self.bars[6:],self.spec)
    def test_duplicate(self):
        with self.assertRaises(ValueError): batch.run(self.bars[:5]+self.bars[4:],self.spec)
    def test_nonpositive_price(self):
        with self.assertRaises(ValueError): batch.run([replace(self.bars[0],open=D(0))]+self.bars[1:],self.spec)
    def test_no_future_effect(self):
        changed=self.bars[:12]+[replace(b,close=b.close*D(2)) for b in self.bars[12:]]
        for engine in (batch,event):
            a,b=engine.run(self.bars,self.spec),engine.run(changed,self.spec)
            self.assertEqual(a.equity_curve[:12],b.equity_curve[:12])
            self.assertEqual([f for f in a.fills if f.time<=self.bars[12].time],[f for f in b.fills if f.time<=self.bars[12].time])
    def test_random_parity(self):
        rng=random.Random(2026)
        for _ in range(100):
            bars=[replace(b,open=D(rng.randint(50,150)),close=D(rng.randint(50,150))) for b in self.bars]
            self.assertEqual(batch.run(bars,self.spec),event.run(bars,self.spec))
    def test_determinism(self): self.assertEqual(event.run(self.bars,self.spec),event.run(self.bars,self.spec))
    def test_flat_no_fills(self):
        bars=[replace(b,open=D(100),close=D(100)) for b in self.bars]
        self.assertEqual(event.run(bars,self.spec).fills,())
    def test_golden_round_trip(self):
        closes=[100,110,90,90]
        bars=[replace(b,open=D(100 if i!=3 else 90),close=D(closes[i])) for i,b in enumerate(self.bars[:4])]
        spec=replace(self.spec,fast=1,slow=2,fee_bps=D(0),slippage_bps=D(0))
        for engine in (batch,event):
            result=engine.run(bars,spec)
            self.assertEqual([(f.side,f.quantity,f.price) for f in result.fills],[('BUY',D(10),D(100)),('SELL',D(10),D(90))])
            self.assertEqual(result.equity,D(9900))
            self.assertEqual(result.quantity,D(0))
    def test_config(self): self.assertEqual(Spec.load('examples/strategy.json'),self.spec)

if __name__=='__main__': unittest.main()
