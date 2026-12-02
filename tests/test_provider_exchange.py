from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from dataclasses import replace
from decimal import Decimal as D
from contextlib import closing
import json
import unittest

from quantedge.agents import request_for,execute
from quantedge.agent_contracts import Source,FixtureProvider,MAX_OUTPUT
from quantedge.provider_exchange import RecordedProvider
from quantedge.campaign import Plan
from quantedge.research_lab import Hypothesis
from quantedge.quant_math import Costs
from fixture_registry import Registry
from quantedge.experiment_registry import canonical,digest
from quantedge.agent_audit import Audit
from quantedge.bulk_data import collect
from test_market_data import fixture

class RecordedProviderTests(unittest.TestCase):
    def plan(self):
        return Plan("BTCUSDT","1h",date(2024,12,31),date(2025,1,1),date(2025,1,2),date(2025,1,3),
                    (Hypothesis("trend",3),Hypothesis("breakout",3)),12,12,2,2,200,7,Costs(),8)
    def envelope(self,p,sources):
        req=request_for(p,sources)
        return {"schema":1,"request_sha256":digest(req),"model_label":"operator-supplied-test",
                "response":FixtureProvider().propose(canonical(req))}
    def test_bound_import(self):
        p=self.plan();sources=(Source("ref","note","test"),)
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"response.json";path.write_text(canonical(self.envelope(p,sources)))
            provider=RecordedProvider(path)
            root=Path(tmp)/"history";reg=Registry(Path(tmp)/"r.sqlite3");audit=Audit(Path(tmp)/"a.sqlite3")
            self.assertTrue(collect(p.symbol,p.interval,p.start,p.end,root,fetch=fixture)["complete"])
            with self.assertRaises(PermissionError): execute(replace(p,symbol="ETHUSDT"),root,reg,audit,provider,sources,provider_id=provider.identity)
            with closing(reg.connect()) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM campaign").fetchone()[0],0)
            a=execute(p,root,reg,audit,provider,sources,provider_id=provider.identity)
            self.assertEqual(a["promotion"],"BLOCKED")
    def test_invalid_envelopes(self):
        p=self.plan();sources=(Source("ref","note","test"),)
        original=self.envelope(p,sources)
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"response.json"
            for changed in (dict(original,schema=True),dict(original,request_sha256="bad"),
                            dict(original,response="x"*(MAX_OUTPUT+1)),dict(original,tool="BUY")):
                path.write_text(canonical(changed))
                with self.assertRaises(ValueError): RecordedProvider(path)
            path.write_text("x"*70000)
            with self.assertRaises(ValueError): RecordedProvider(path)
    def test_large_valid_request(self):
        sources=tuple(Source("ref"+str(i),"note","x"*8000) for i in range(8))
        req=request_for(self.plan(),sources)
        response=json.loads(FixtureProvider().propose(canonical(req)))
        self.assertEqual(len(response["proposals"]),2)
