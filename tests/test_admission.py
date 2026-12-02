from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import closing
import unittest
import subprocess
import sys
import os
from quantedge.admission import AdmissionBlocked,protect_dates
from quantedge.experiment_registry import Registry
from quantedge import campaign,agents,edge_study,rotation_study,flow_study,predictive
from quantedge import campaign_smoke,edge_smoke,rotation_smoke,flow_smoke,multi_year_smoke,research_lab
from quantedge.bulk_data import collect
from quantedge.monthly_data import collect as collect_months,selection
from quantedge.market_data import ArchiveSpec,download
from quantedge.funding_data import FundingMonth,acquire
from quantedge.research_data import pins
from fixture_registry import Registry as FixtureRegistry

class AdmissionTests(unittest.TestCase):
    def test_default_registry_and_existing_unfinished_campaign(self):
        with TemporaryDirectory() as t:
            path=Path(t)/"r.sqlite3"
            fixture=FixtureRegistry(path);cid=fixture.register({},2);fixture.claim(cid)
            seq=fixture.begin(cid,"old",{})
            r=Registry(path)
            for call in (lambda:r.register({},1),lambda:r.claim(cid),lambda:r.begin(cid,"new",{})):
                with self.assertRaises(AdmissionBlocked): call()
            self.assertEqual(len(r.inspect(cid)["trials"]),1)
            # Closing an already attempted experiment is allowed; no new evaluation.
            r.finish(cid,seq,"FAILED",{"reason":"closed during freeze"})
            r.close(cid,"FAILED",{})
            self.assertEqual(r.inspect(cid)["status"],"FAILED")
    def test_supported_runners_block_before_inputs_or_provider(self):
        with TemporaryDirectory() as t:
            r=Registry(Path(t)/"r.sqlite3")
            # Invalid placeholders deliberately demonstrate that admission runs first.
            calls=(lambda:campaign.run(None,None,r),
                   lambda:agents.execute(None,None,r,None,None,None),
                   lambda:edge_study.compare(None,None,None,None,None,None,None,None,r),
                   lambda:rotation_study.compare(None,r,None,None,None,None,None,None),
                   lambda:flow_study.compare(None,None,r,None,None,None,None,None,None,None,None),
                   lambda:predictive.registered_segments(None,None,None,None,None,None,None,r))
            for call in calls:
                with self.assertRaises(AdmissionBlocked): call()
            with closing(r.connect()) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM attempt").fetchone()[0],0)
    def test_smoke_and_unregistered_cli_block_before_acquisition(self):
        for module in (campaign_smoke,edge_smoke,rotation_smoke,flow_smoke,multi_year_smoke,research_lab):
            with self.subTest(module=module.__name__),self.assertRaises(AdmissionBlocked): module.main()
    def test_unregistered_range_and_real_cli_block(self):
        with self.assertRaises(AdmissionBlocked):
            research_lab.run_range(None,None,None,None,None,None)
        root=Path(__file__).resolve().parents[1]
        with TemporaryDirectory() as t:
            env=dict(os.environ,PYTHONPATH=str(root))
            for module,args in (("quantedge.edge_smoke",[]),
                                ("quantedge.agents",["missing-plan.json","--openai-model","unused-model","--allow-paid-provider"]),
                                ("quantedge.agents",["missing-plan.json","--response","missing-response.json"])):
                r=subprocess.run([sys.executable,"-m",module,*args],cwd=t,env=env,capture_output=True,text=True,timeout=10)
                self.assertNotEqual(r.returncode,0)
                self.assertIn("RESEARCH_ADMISSION_BLOCKED",r.stderr)
                self.assertEqual(list(Path(t).iterdir()),[])
    def test_historical_workflows_are_manual_only(self):
        root=Path(__file__).resolve().parents[1]/".github"/"workflows"
        for name in ("research-campaign","economic-research","rotation","flow-research","multi-year"):
            s=(root/(name+".yml")).read_text()
            self.assertIn("on:\n  workflow_dispatch:\npermissions:",s)
    def test_reserved_dates_fail_before_access(self):
        a=date(2025,2,1);b=date(2025,12,31)
        protect_dates(date(2025,1,1),date(2025,1,31))
        protect_dates(date(2026,1,1),date(2026,1,2))
        def no_fetch(*args): self.fail("unexpected network acquisition")
        with TemporaryDirectory() as t:
            root=Path(t)/"absent"
            calls=(lambda:collect("BTCUSDT","1h",a,b,root,fetch=no_fetch),
                   lambda:collect_months(root,"ETHUSDT","1h",a,a,fetch=no_fetch),
                   lambda:selection(root,"BTCUSDT","1h",a,a),
                   lambda:download(ArchiveSpec("BTCUSDT","1h",a),fetch=no_fetch),
                   lambda:acquire(root,FundingMonth("BTCUSDT",a),fetch=no_fetch),
                   lambda:pins(root,"BTCUSDT","1h",a,b),
                   lambda:protect_dates(date(2024,12,31),a))
            for call in calls:
                with self.assertRaises(AdmissionBlocked): call()
            self.assertFalse(root.exists())
