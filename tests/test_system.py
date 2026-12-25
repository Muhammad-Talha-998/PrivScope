import asyncio
import json
import subprocess
import unittest
from unittest.mock import AsyncMock
from pathlib import Path

from fastapi.testclient import TestClient

from privscope.agent import AgentRunner, Budget, deterministic_report
from privscope.app import create_app
from privscope.models import ExposureRequest
from privscope.policy import analyze

ROOT = Path(__file__).resolve().parents[1]
REQUEST = {"documents":[{"id":"D01","kind":"log","size_band":"small"}],
           "signals":[], "purpose":"ai_debugging","recipient":"external_ai"}

def call(name,args=None):
    return {"candidates":[{"content":{"parts":[{"functionCall":{"name":name,"args":args or {}}}]}}]}

class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(create_app())
        self.client.__enter__()
        self.addCleanup(self.client.__exit__,None,None,None)

    def test_browser_api_policy_agreement(self):
        script = """
          import {scanBundle} from './privscope/static/core.mjs';
          const docs=[{text:'Email: a@example.invalid; City: Test City'},{text:'Name: Test User; Email: a@example.invalid'}];
          console.log(JSON.stringify(['consistent','isolated'].map(link_mode=>scanBundle(docs,{link_mode}))));
        """
        bundles=json.loads(subprocess.check_output(['node','--input-type=module','-e',script],cwd=ROOT))
        for bundle in bundles:
            result=self.client.post('/api/assess',json=bundle['metadata'])
            self.assertEqual(result.status_code,200)
            actual=result.json()['assessment']
            for k in ('verdict','before_index','after_index','linked_aliases','residual_linked_aliases','category_counts'):
                self.assertEqual(actual[k],bundle['assessment'][k],k)
            self.assertEqual([f['id'] for f in actual['findings']],[f['id'] for f in bundle['assessment']['findings']])
    def test_expanded_category_browser_backend_agreement(self):
        script = """
        import {scanBundle} from './privscope/static/core.mjs';
        const docs=[{text:'Employee ID: EMP-0042; My salary is PKR 50,000. Diagnosis: fictional condition'},
                    {text:'EMP-0042 completed a task. My Instagram handle is @fictional_user. MAC: 02:00:00:00:00:01'}];
        console.log(JSON.stringify(scanBundle(docs)));
        """
        bundle=json.loads(subprocess.check_output(['node','--input-type=module','-e',script],cwd=ROOT))
        r=self.client.post('/api/assess',json=bundle['metadata'])
        self.assertEqual(r.status_code,200,r.text)
        actual=r.json()['assessment']
        for k in ('verdict','before_index','after_index','category_counts','linked_aliases','total_occurrences'):
            self.assertEqual(actual[k],bundle['assessment'][k],k)
        self.assertNotIn('EMP-0042',r.text)
        self.assertNotIn('50,000',r.text)

    def test_rejected_payload_never_echoed(self):
        for extra in ({'raw':'private-input'},{'use_ai':True,'consent':False}):
            r=self.client.post('/api/assess',json=REQUEST|extra)
            self.assertEqual(r.status_code,422)
            self.assertNotIn('private-input',r.text)
    def test_duplicate_json_and_cross_origin(self):
        r=self.client.post('/api/assess',content='{"a":1,"a":1}',headers={'Content-Type':'application/json'})
        self.assertEqual(r.status_code,422)
        r=self.client.post('/api/assess',json=REQUEST,headers={'Sec-Fetch-Site':'cross-site'})
        self.assertEqual(r.status_code,403)
    def test_ui_and_assets(self):
        for path in ('/','/static/core.mjs','/static/ui.mjs','/static/styles.css','/healthz'):
            self.assertEqual(self.client.get(path).status_code,200,path)
class AgentTests(unittest.IsolatedAsyncioTestCase):
    async def run_script(self,responses,**options):
        provider=AsyncMock()
        provider.configured=True
        provider.generate.side_effect=responses
        a=analyze(ExposureRequest.model_validate(REQUEST))
        return await AgentRunner(provider,**options).run(a,'ai_debugging','external_ai','isolated')
    async def test_accepted_only_after_observing_evidence(self):
        report=deterministic_report(analyze(ExposureRequest.model_validate(REQUEST))).model_dump()
        r=await self.run_script([call('submit_review',report),call('get_exposure_summary'),call('list_findings'),call('submit_review',report)])
        self.assertEqual(r['status'],'completed')
        self.assertTrue(any(e['name']=='evidence_gate' for e in r['events']))
    async def test_repetition(self):
        r=await self.run_script([call('get_exposure_summary')]*3)
        self.assertEqual(r['error_code'],'repeated_tool_call')
    async def test_malformed_provider(self):
        r=await self.run_script([{'candidates':[None]}])
        self.assertEqual(r['error_code'],'invalid_model_protocol')
    async def test_invalid_arguments_and_unknown_tool(self):
        r=await self.run_script([call('list_findings',{'limit':'1'}),call('unlisted')],max_model_calls=2)
        self.assertEqual(r['mode'],'deterministic')
        self.assertEqual([e['name'] for e in r['events'] if e['type']=='guard'],['invalid_arguments','unknown_tool'])
    async def test_budget_across_concurrent_requests(self):
        b=Budget(2)
        self.assertEqual(sum(await asyncio.gather(*(b.take() for _ in range(20)))),2)
