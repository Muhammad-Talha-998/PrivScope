import test from "node:test";
import assert from "node:assert/strict";
import {detect,scanBundle,receipt} from "../privscope/static/core.mjs";

const cases=[
 ["My name is Ayan Malik, a student.","name","Ayan Malik"],
 ["My student ID is GF-2026-1842.","student_id","GF-2026-1842"],
 ["My API key (FAKE_KEY_123456789) was removed.","credential","FAKE_KEY_123456789"],
 ["My residence at 123 Example Street, Springfield.","address","123 Example Street, Springfield"],
 ["Email me at qa@example.invalid.", "email","qa@example.invalid"],
 ['password="demo value with spaces"','credential','demo value with spaces'],
 ['OTP is 583201','credential','583201'],
 ['Authorization: Bearer DEMO_VALUE_123','credential','DEMO_VALUE_123'],
 ['user /home/synthetic/notes.md','user_path','synthetic'],
 ['Roll no: 26F-0000','student_id','26F-0000'],
 ['Name: Test Person','name','Test Person'],
 ['شہر: فرضی شہر','location','فرضی شہر'],
 ['Note 😀; Institution: Example College','organization','Example College'],
 ['Card: 4111 1111 1111 1111','payment_card','4111 1111 1111 1111'],
 ['CNIC: 00000-0000000-0','national_id','00000-0000000-0'],
 ['Account number: 0000123499','bank_account','0000123499'],
 ['DOB: 2000-01-01','date_of_birth','2000-01-01'],
 ['Ticket ID: DEMO-0001','transaction_id','DEMO-0001'],
 ['Address: 123 Sample Road','address','123 Sample Road'],
 ['Log host 192.0.2.5 responded','ip_address','192.0.2.5'],
 ['Phone 0300-0000000','phone','0300-0000000']
];
for(const [input,category,value] of cases)test('exact spans: '+input,()=>{
 const n=input.indexOf(value);
 assert.deepEqual(detect(input).map(x=>[x.category,x.start,x.end]),[[category,n,n+value.length]]);
 const r=scanBundle([{text:input}]).docs[0];
 assert.equal(r.sanitized,input.slice(0,n)+'['+r.spans[0].token+']'+input.slice(n+value.length));
});
for(const input of ['api_key=YOUR_API_KEY','password=process.env.PASSWORD','4111 1111 1111 1112','Host 999.0.0.1','Read /home/public/readme.md','Build completed successfully.'])test('negative: '+input,()=>assert.deepEqual(detect(input),[]));
test('metadata boundary, links and output isolation',()=>{
 const email='sample@example.invalid', docs=[{title:'private filename',text:email},{text:email.toUpperCase()}];
 const a=scanBundle(docs), b=scanBundle(docs,{link_mode:'consistent'});
 assert.equal(a.metadata.signals.length,1); assert.deepEqual(a.metadata.signals[0].document_ids,['D01','D02']);
 assert.notEqual(a.docs[0].sanitized,a.docs[1].sanitized);
 assert.equal(b.docs[0].sanitized,b.docs[1].sanitized);
 assert.doesNotMatch(JSON.stringify(a.metadata),/private filename|example.invalid/i);
});
test('receipts hash sanitized bytes only',async()=>{
 const a=scanBundle([{text:'OTP is 583201'}]);
 const rec=await receipt(a);
 assert.doesNotMatch(JSON.stringify(rec),/583201/);
 assert.match(JSON.stringify(rec),/[a-f0-9]{64}/);
});
test('manual review handles an unlabelled name missed by rules',()=>{
 const input='Ask Mira tomorrow.'; assert.equal(detect(input).length,0);
 assert.equal(scanBundle([{text:input,manual:[{start:4,end:8,category:'name'}]}]).docs[0].sanitized,'Ask [NAME-D01-001] tomorrow.');
});
test('manual labels and retention fail closed',()=>{
 for(const m of [{start:1,end:9,category:'name'},{start:0,end:1,category:'constructor'}]) assert.throws(()=>detect('123', [m]));
 assert.throws(()=>scanBundle([{text:'foo'}],{retain:['credential']}));
});
