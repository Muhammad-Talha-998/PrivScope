import test from 'node:test';
import assert from 'node:assert/strict';
import {detect,scanBundle} from '../privscope/static/core.mjs';
import {quickReview,rewriteLocally,SAMPLE} from '../privscope/static/quick-core.mjs';
import {quickReview as webReview} from '../web/dist/quick-core.mjs';
const positives=[
 ['میرا نام احمد خان ہے۔','name','احمد خان'],
 ['میرا شناختی نمبر ۳۵۲۰۲-۱۲۳۴۵۶۷-۱ ہے۔','national_id','۳۵۲۰۲-۱۲۳۴۵۶۷-۱'],
 ['فون نمبر: ۰۳۰۰-۱۲۳۴۵۶۷','phone','۰۳۰۰-۱۲۳۴۵۶۷'],
 ['رول نمبر: CS-2026-1842','student_id','CS-2026-1842'],
 ['تاریخ پیدائش: ۲۰۰۰-۰۱-۰۱','date_of_birth','۲۰۰۰-۰۱-۰۱'],
 ['mera nam Ayan Malik hai.','name','Ayan Malik'],
 ['Mera mobile number 0300 123 4567 hai.','phone','0300 123 4567'],
 ['My passport number is AB1234567.','national_id','AB1234567'],
 ['My SSN is 000-12-3456.','national_id','000-12-3456'],
 ['Employee ID: EMP-0042','record_id','EMP-0042'],
 ['Patient number: PT-12345','record_id','PT-12345'],
 ['MRN: DEMO1234','record_id','DEMO1234'],
 ['My Instagram handle is @fictional_user.','social_handle','@fictional_user'],
 ['Profile: https://linkedin.com/in/example-profile/','social_handle','example-profile'],
 ['Contact qa [at] example [dot] invalid','email','qa [at] example [dot] invalid'],
 ['Email: ｔｅｓｔ＠ｅｘａｍｐｌｅ．ｉｎｖａｌｉｄ','email','ｔｅｓｔ＠ｅｘａｍｐｌｅ．ｉｎｖａｌｉｄ'],
 ['Email: qa@exam\u200Bple.invalid','email','qa@exam\u200Bple.invalid'],
 ['Call me on (202) 555-0147.','phone','(202) 555-0147'],
 ['My bank account number is 00012345678.','bank_account','00012345678'],
 ['Birth date is 5 January 2000.','date_of_birth','5 January 2000'],
 ['My residence at 42 Example Street.','address','42 Example Street'],
 ['GPS coordinates: 31.1234, 73.4567','location','31.1234, 73.4567'],
 ['My API key is SAMPLE_TOKEN_1234567.','credential','SAMPLE_TOKEN_1234567'],
 ['password is DEMO_PASSWORD_123','credential','DEMO_PASSWORD_123'],
 ['database postgresql://demo:DEMO_PASSWORD@localhost:5432/sample','credential','DEMO_PASSWORD'],
 ['url https://example.invalid/path?token=DEMO-TOKEN-1234&foo=bar','credential','DEMO-TOKEN-1234'],
 ['Authorization: Basic ZGVtbzpub3Qtc2VjcmV0','credential','ZGVtbzpub3Qtc2VjcmV0'],
 ['Set session_token=DEMOSESSION12345678','credential','DEMOSESSION12345678'],
 ['Server 2001:db8::1 logged an error','ip_address','2001:db8::1'],
 ['MAC: 02:00:00:00:00:01','network_id','02:00:00:00:00:01'],
 ['File C:/Users/DemoUser/src/main.cpp','user_path','DemoUser'],
 ['Diagnosis: fictional condition','health_information','fictional condition'],
 ['My national ID is 35202-1234567-1','national_id','35202-1234567-1'],
 ['My password is DEMO_TOKEN_4567','credential','DEMO_TOKEN_4567']
];
for(const [input,c,v] of positives)test('expanded pattern: '+c+' '+input,()=>{
 const d=detect(input);assert.ok(d.some(x=>x.category===c&&x.value===v),JSON.stringify(d));
 const r=quickReview(input);assert.ok(!r.maskedDraft.includes(v),r.maskedDraft);assert.ok(!r.output.includes(v),r.output);
 assert.deepEqual(webReview(input),r);
});
const negatives=['I am a Software Engineer.','I am Fast Learner.','This is Customer Service.','See https://x.com/intent/tweet for sharing.','My API key is not working.','My C++ program uses std::vector.','Version 3.8.2 and 12.0 are installed.','The API key is missing.','The password is removed.','A phone number can be 7 digits.','The string foo@bar is not an email.','The account number is unknown.','This is a simple SQL query.','The idea of health information is important.','See example.invalid/docs.','The program received error code 1234.','A project ID is not necessarily private.','My name is unknown.','mera naam hai.','Calculate +123456789.','The student ID field is empty.','The class ab::cd compiles.','The birth rate is 3.1%.','Read /home/public/readme.md','This fictional software is safe.'];
for(const input of negatives)test('false-positive guard: '+input,()=>assert.deepEqual(detect(input),[]));
test('local rewrite removes identity-only sentences and preserves safe facts',()=>{
 const r=quickReview(SAMPLE);
 assert.match(r.output,/^Hi\./);assert.doesNotMatch(r.output,/\[NAME|\[STUDENT_ID|\[EMAIL/);
 assert.match(r.output,/Removing the blank row fixes the issue\./);assert.match(r.output,/How can I handle empty rows without crashing my program\?/);
 assert.match(r.maskedDraft,/\[EMAIL/);
});
test('natural LinkedIn rewrite preserves facts with no invented actions',()=>{
 const s='My name is Ayan Malik, and I am a Computer Science student at Greenfield University. My student ID is GF-2026-1842, and my personal email is ayan.malik@example.com. During development, I accidentally exposed my API key (FAKE_KEY_123456789) in my GitHub repository. I have since removed it.';
 const r=quickReview(s);
 assert.match(r.output,/I am a Computer Science student at Greenfield University\./);
 assert.match(r.output,/I accidentally exposed my API key in my GitHub repository\. I have since removed it\./);
 assert.doesNotMatch(r.output,/revoked|rotated|cleaned history|Ayan Malik|GF-2026-1842|FAKE_KEY|ayan.malik/);
});
test('Roman Urdu and Urdu review language, safe question and name handling',()=>{
 const roman=quickReview('Assalamualaikum, mera naam Ahmed Khan hai.\nMeri student ID CS-2026-1842 hai aur meri email ahmed1842@example.com hai.\nMera C++ program CSV file read karty waqt crash ho jata hai jab last row empty hoti hai.\nKya koi bata sakta hai k is problem ko kaise solve karun?');
 assert.equal(roman.language,'roman');assert.doesNotMatch(roman.output,/Ahmed Khan|CS-2026-1842|ahmed1842@example.com/);assert.match(roman.output,/Kya koi bata sakta hai k is problem ko kaise solve karun\?/);
 const urdu=quickReview('میرا نام احمد خان ہے۔\nفون نمبر: ۰۳۰۰-۱۲۳۴۵۶۷\nمجھے سی پلس پلس کا پروگرام سمجھنا ہے۔');
 assert.equal(urdu.language,'urdu');assert.doesNotMatch(urdu.output,/احمد خان|۰۳۰۰-۱۲۳۴۵۶۷/);assert.match(urdu.output,/مجھے سی پلس پلس کا پروگرام سمجھنا ہے۔/);
});
test('context flags without rewriting facts',()=>{
 const draft='My salary is 50,000. My medical records are private. I will be away for a week.';
 const r=quickReview(draft);
 assert.ok(r.score<80);assert.ok(r.contextual.some(f=>f.id==='financial_context'));assert.ok(r.contextual.some(f=>f.id==='health_context'));assert.ok(r.contextual.some(f=>f.id==='routine'));assert.doesNotMatch(r.output,/50,000/);assert.match(r.output,/My medical records are private\. I will be away for a week\./);
});
test('confidential records are held even with no exact detected span',()=>{
 const r=quickReview('This is a confidential document. Please review this code.');assert.equal(r.verdict,'Hold');assert.ok(r.contextual.some(x=>x.id==='confidential'));
});
test('audience-aware readiness without automatic retaining',()=>{
 const s='My email is qa@example.invalid.';
 const a=quickReview(s,'public'),b=quickReview(s,'support');
 assert.ok(a.score<b.score);assert.ok(!b.maskedDraft.includes('qa@example.invalid'));
});
test('ambiguous sensitive sentences remain masked, not invented or deleted',()=>{
 const s='I did not send my API key (DEMO_TOKEN_XX) to the recipient. My name is Ayan Malik because I want you to update my certificate.';
 const r=quickReview(s);
 assert.match(r.output,/I did not send my API key/);
 assert.match(r.output,/recipient/);
});
test('all pure disclosure text retains a readable masked fallback',()=>{
 const r=quickReview('My name is Ayan Malik.');assert.ok(r.output.trim());assert.match(r.output,/\[NAME/);
});

test('self-introduction with conjunction and disambiguated role',()=>{const r=quickReview('My name is John Smith and I need help with C++.');assert.doesNotMatch(r.maskedDraft,/John Smith/);assert.equal(r.output,'I need help with C++.')});
test('context-only unique identity and event time prevent Ready verdict',()=>{const r=quickReview('I am the only student from Example Town in my class. My graduation ceremony is at 10:00 tomorrow.');assert.ok(r.score<80);assert.ok(r.contextual.some(c=>c.id==='rare_role'));assert.ok(r.contextual.some(c=>c.id==='location_time'))});
test('personal finance, international phone and self-introduction patterns',()=>{const cases=[['My salary is PKR 50,000.','financial_information','PKR 50,000'],['Contact +12025550147','phone','+12025550147'],['I am John Smith.','name','John Smith']];for(const [s,cat,value] of cases){const x=quickReview(s);assert.ok(x.findings.some(f=>f.category===cat),JSON.stringify(x));assert.ok(!x.maskedDraft.includes(value));}});

test('cross-document identity propagation masks unlabelled repeats',()=>{
 const data=[{text:'My name is Ayan Malik. My student ID is GF-2026-1842.'},{text:'Ayan Malik completed a task. GF-2026-1842 requested help.'}];
 const bundle=scanBundle(data);
 assert.doesNotMatch(bundle.docs[1].sanitized,/Ayan Malik|GF-2026-1842/);
 assert.ok(bundle.assessment.linked_aliases>=2);
 assert.ok(bundle.docs[1].spans.every(s=>s.method==='pattern'));
});
test('cross-document repeated value boundary protects unrelated text',()=>{
 const b=scanBundle([{text:'Name: Mira Patel'},{text:'Mira Patel spoke. Mira Patelson is a different person. MIRА should not be guessed.'}]);
 assert.match(b.docs[1].sanitized,/Mira Patelson/);assert.doesNotMatch(b.docs[1].sanitized,/Mira Patel spoke/);
});
test('already masked text is not redisclosed as raw input',()=>{
 const s='My name is [NAME-D01-001]. My email is [EMAIL-D01-001].';assert.deepEqual(detect(s),[]);
});
test('long input processing stays bounded and preserves UTF-16 offsets',()=>{
 const start=performance.now();
 for(const t of ['a'.repeat(60000),' '.repeat(60000),'a@'.repeat(30000),'1'.repeat(60000)])assert.deepEqual(detect(t),[]);
 assert.ok(performance.now()-start<4000);
 const s='😀 Text: qa@exam\u200Bple.invalid';const d=detect(s);assert.equal(s.slice(d[0].start,d[0].end),'qa@exam\u200Bple.invalid');
});
test('new category metadata contains no original record values',()=>{
 const r=scanBundle([{text:'Employee ID: EMP-0042; My salary is PKR 50,000. Diagnosis: fictional condition'}]);
 assert.doesNotMatch(JSON.stringify(r.metadata),/EMP-0042|50,000|fictional condition/);
});

test('international IBAN checksum and obfuscated email normalization',()=>{
 const good=detect('IBAN DE89 3704 0044 0532 0130 00.');assert.ok(good.some(s=>s.category==='bank_account'));
 const bad=detect('IBAN DE99 3704 0044 0532 0130 00.');assert.equal(bad.length,0);
 const bundle=scanBundle([{text:'Email me at qa@example.invalid.'},{text:'Email me at qa [at] example [dot] invalid.'}]);assert.equal(bundle.metadata.signals.filter(s=>s.category==='email').length,1);assert.equal(bundle.assessment.linked_aliases,1);
});
