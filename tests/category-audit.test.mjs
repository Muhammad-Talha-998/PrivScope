import test from 'node:test';
import assert from 'node:assert/strict';
import {detect,categories,scanBundle} from '../web/dist/core.mjs';
import {quickReview} from '../web/dist/quick-core.mjs';
import {detect as pythonWebDetect} from '../privscope/static/core.mjs';
const audit={
 credential:[['API_TOKEN=DEMO_TOKEN_87654321','DEMO_TOKEN_87654321'],['Authorization: Bearer synthetic-secret-001','synthetic-secret-001'],['PIN: 1234','1234']],
 payment_card:[['Card: 4111-1111-1111-1111','4111-1111-1111-1111'],['Card: 378282246310005','378282246310005']],
 bank_account:[['Account number: 0001234567','0001234567'],['IBAN GB82 WEST 1234 5698 7654 32','GB82 WEST 1234 5698 7654 32']],
 national_id:[['CNIC 35202-1234567-1','35202-1234567-1'],['Passport: AB1234567','AB1234567']],
 student_id:[['Roll number: 26F-0525','26F-0525'],['Student ID: CS-2026-1842','CS-2026-1842']],
 email:[['Email: fictional.person+test@example.invalid','fictional.person+test@example.invalid'],['Contact jane [at] example [dot] org','jane [at] example [dot] org']],
 phone:[['+92-300-1234567','+92-300-1234567'],['Mobile: (202) 555-0147','(202) 555-0147']],
 name:[['Name: Demo Person','Demo Person'],['My name is Jane Doe and I need help.','Jane Doe']],
 address:[['Billing address: 42 Test Street','42 Test Street'],['Mailing address: 17 Sample Lane','17 Sample Lane']],
 ip_address:[['Host 192.0.2.1 connected.','192.0.2.1'],['Server 2001:db8::1 disconnected.','2001:db8::1']],
 user_path:[['C:\\Users\\Fictional\\notes.txt','Fictional'],['/Users/Fictional/code.cpp','Fictional']],
 date_of_birth:[['DOB: 1999-12-31','1999-12-31'],['Born on February 2, 2001.','February 2, 2001']],
 location:[['My hometown is Fictional Town.','Fictional Town'],['GPS: 31.1234, 73.4567','31.1234, 73.4567']],
 organization:[['My employer is Example Company.','Example Company'],['University: Sample Institute','Sample Institute']],
 transaction_id:[['Order ID: DEMO-12345','DEMO-12345'],['Tracking number is TRACK-9999.','TRACK-9999']],
 record_id:[['Employee ID: EMP-5678','EMP-5678'],['"patient_id":"PT-0123456"','PT-0123456']],
 social_handle:[['Twitter handle: @fictional_test','@fictional_test'],['My Instagram username is fictional-user.','fictional-user']],
 network_id:[['MAC 00:11:22:33:44:55','00:11:22:33:44:55'],['Device MAC: AA-BB-CC-DD-EE-FF','AA-BB-CC-DD-EE-FF']],
 health_information:[['Diagnosis: fictional condition','fictional condition'],['My blood type is AB+.','AB+']],
 financial_information:[['My salary is PKR 80,000.','PKR 80,000'],['My savings are private. My net worth is $1234.56.','$1234.56']]
};
test('all declared categories have distinct coverage',()=>assert.deepEqual(Object.keys(audit).sort(),Object.keys(categories).sort()));
for(const [category,cases] of Object.entries(audit)) for(const [input,value] of cases) test('category audit '+category+' '+input,()=>{
 const detected=detect(input),hit=detected.find(x=>x.category===category&&x.value===value);
 assert.ok(hit,JSON.stringify(detected));assert.deepEqual(detected,pythonWebDetect(input));
 assert.equal(input.slice(hit.start,hit.end),value);
 const r=quickReview(input);assert.ok(!r.maskedDraft.includes(value),r.maskedDraft);assert.ok(!r.output.includes(value),r.output);
 const b=scanBundle([{text:input}]);assert.ok(!b.docs[0].sanitized.includes(value));
});
const safe=['API_TOKEN=YOUR_API_TOKEN','The card number is invalid: 4111 1111 1111 1112','IBAN GB00 WEST 1234 5698 7654 32','My passport is missing.','The student ID field is empty.','The string foo@bar is invalid.','Calculate +123456789.','I am a Software Engineer.','Read address of a C++ object.','IP 999.0.0.1 is invalid.','Read /home/public/readme.md','The date 2024-01-01 is a release date.','Coordinates: 111.1234, 200.1234','My employer is unknown.','Tracking number is missing.','My patient ID is unknown.','My Instagram username is private.','The device code AA-BB is a placeholder.','My blood type is unknown.','My savings are private.'];
for(const input of safe)test('audit safe: '+input,()=>assert.deepEqual(detect(input),[]));
