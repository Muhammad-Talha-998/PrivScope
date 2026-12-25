import test from 'node:test';
import assert from 'node:assert/strict';
import {quickReview,SAMPLE} from '../privscope/static/quick-core.mjs';
import {quickReview as webReview} from '../web/dist/quick-core.mjs';
const linkedIn='Hello everyone!\n\nMy name is Ayan Malik, and I am a Computer Science student at Greenfield University. My student ID is GF-2026-1842, and my personal email is ayan.malik@example.com.\n\nI recently completed my first AI-powered application.\n\nDuring development, I accidentally exposed my API key (FAKE_KEY_123456789) in my GitHub repository. I have since removed it and learned the importance of environment variables and secure credential management.\n\nI am currently looking for internship opportunities in software engineering and artificial intelligence. You can contact me directly at +1-202-555-0147 or visit my residence at 123 Example Street, Springfield.\n\nThank you!';
test('public programming preserves the question and technical details',()=>{
 const r=quickReview(SAMPLE);
 assert.equal(r.verdict,'Hold');
 assert.deepEqual(new Set(r.findings.map(f=>f.category)),new Set(['name','student_id','email']));
 for(const privateValue of ['Ahmed Khan','CS-2026-1842','ahmed1842@example.com']) assert.ok(!JSON.stringify(r).includes(privateValue));
 assert.match(r.output,/My C\+\+ program crashes while reading a UTF-8 CSV file whenever the last row is blank\. Removing the blank row fixes the issue\./);
 assert.match(r.output,/How can I handle empty rows without crashing my program\?/);
 assert.deepEqual(webReview(SAMPLE),r);
});
test('LinkedIn masks private values and preserves factual status',()=>{
 const r=quickReview(linkedIn);
 for(const value of ['Ayan Malik','GF-2026-1842','ayan.malik@example.com','FAKE_KEY_123456789','+1-202-555-0147','123 Example Street, Springfield'])assert.ok(!JSON.stringify(r).includes(value),value);
 for(const category of ['credential','name','student_id','email','phone','address'])assert.ok(r.findings.some(f=>f.category===category),category);
 assert.match(r.output,/I have since removed it/);assert.match(r.output,/I recently completed my first AI-powered application/);assert.match(r.output,/looking for internship opportunities/);
 assert.doesNotMatch(r.output,/revoked|rotated|cleaned.*history|contact me.*LinkedIn/i);
});
test('Roman Urdu retains technical prose',()=>{
 const r=quickReview('Assalamualaikum, mera naam Ahmed Khan hai.\nMeri student ID CS-2026-1842 hai aur meri email ahmed1842@example.com hai.\nMera C++ program CSV file read karty waqt crash ho jata hai jab last row empty hoti hai.');
 assert.doesNotMatch(r.output,/Ahmed Khan|ahmed1842@example.com|CS-2026-1842/);
 assert.match(r.output,/Mera C\+\+ program CSV file read karty waqt crash ho jata hai jab last row empty hoti hai/);
});
test('safe technical draft unchanged',()=>{
 const s='My C++ application crashes when it encounters an empty row in a CSV file. How can I safely skip empty rows while preserving the remaining records?';
 const r=quickReview(s);assert.equal(r.output,s);assert.equal(r.findings.length,0);assert.ok(r.score>=80);
});
test('repeat discovered names masked and manual miss handled',()=>{
 const text='My name is Ahmed Khan. Ahmed Khan wrote a note. Ask Mira tomorrow.';
 const r=quickReview(text,'public',[{start:text.indexOf('Mira'),end:text.indexOf('Mira')+4,category:'name'}]);
 assert.doesNotMatch(r.output,/Ahmed Khan|Mira/);
});
test('empty oversized invalid audience rejected and literal markup left as text',()=>{
 for(const s of ['', '  ', 'x'.repeat(3501)])assert.throws(()=>quickReview(s));
 assert.throws(()=>quickReview('abc','constructor'));
 assert.equal(quickReview('<script>hello</script>').output,'<script>hello</script>');
});
