import test from 'node:test';
import assert from 'node:assert/strict';
import {validateInput,validateOutput,onRequestPost} from '../functions/api/ai-review.js';
import {quickReview,SAMPLE} from '../dist/quick-core.mjs';
const local=quickReview(SAMPLE);
const input={audience:'public',maskedText:local.maskedDraft,categories:local.findings.map(f=>f.category),consent:true};
const safe={score:35,summary:'Hold. Remove private identifiers.',findings:['name','email','student_id'],output:local.output};
const req=(payload=input,origin='https://privscope.example')=>new Request('https://privscope.example/api/ai-review',{method:'POST',headers:{'Origin':origin,'Content-Type':'application/json','CF-Connecting-IP':'192.0.2.1'},body:JSON.stringify(payload)});
test('only explicit consent and masked input accepted',()=>{
 assert.ok(validateInput(input));assert.equal(validateInput({...input,consent:false}),false);assert.equal(validateInput({...input,maskedText:SAMPLE}),false);assert.equal(validateInput({...input,original:SAMPLE}),false);
});
test('guard rejects unsupported facts and disclosed identifiers',()=>{
 assert.ok(validateOutput(safe,local.maskedDraft));assert.equal(validateOutput({...safe,output:local.output+' I revoked my key.'},local.maskedDraft),false);assert.equal(validateOutput({...safe,output:'Email alice@example.com'},local.maskedDraft),false);
});
test('provider disabled and cross origin fail closed',async()=>{
 assert.equal((await onRequestPost({request:req(),env:{}})).status,503);
 assert.equal((await onRequestPost({request:req(input,'https://evil.example'),env:{PRIVSCOPE_AI_ENABLED:'1',AI:{}}})).status,403);
});
test('mock inference uses masked data and accepts validated schema',async()=>{
 let called=0;const AI={run:async(model,options)=>{called++;assert.doesNotMatch(JSON.stringify(options),/Ahmed Khan|CS-2026-1842|ahmed1842@example.com/);return {choices:[{message:{content:JSON.stringify(safe)}}]}}};
 const response=await onRequestPost({request:req(),env:{AI,PRIVSCOPE_AI_ENABLED:'1'}});assert.equal(response.status,200);assert.equal((await response.json()).mode,'ai');assert.equal(called,1);
});
test('mock provider failure returns usable fallback message',async()=>{
 const response=await onRequestPost({request:req(),env:{AI:{run(){throw new Error('quota')}},PRIVSCOPE_AI_ENABLED:'1'}});assert.equal(response.status,503);assert.match((await response.json()).error,/local masked draft/);
});

test('Roman Urdu aliases do not create spurious detections',()=>{
 const local=quickReview('Assalamualaikum, mera naam Ahmed Khan hai.\nMeri student ID CS-2026-1842 hai aur meri email ahmed1842@example.com hai. Mera C++ program CSV file read karty waqt crash ho jata hai.');
 const data={audience:'public',maskedText:local.maskedDraft,categories:local.findings.map(f=>f.category),consent:true};
 assert.ok(validateInput(data));
 assert.ok(validateOutput({score:40,summary:'Hold. Review private identifiers.',findings:data.categories,output:local.output},local.maskedDraft));
});
