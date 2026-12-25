import {detect,scanBundle,categories} from './core.mjs';
export const MAX_DRAFT=3500;
export const AUDIENCES=Object.freeze({
 public:{label:'Public audience',purpose:'public_post',recipient:'public'},
 ai:{label:'AI assistant',purpose:'ai_debugging',recipient:'external_ai'},
 support:{label:'Verified support',purpose:'support_request',recipient:'verified_support'},
 academic:{label:'Academic / trusted recipient',purpose:'academic_feedback',recipient:'trusted_collaborator'}
});
const alwaysHigh=new Set(['credential','payment_card','national_id','bank_account','date_of_birth','address','health_information','record_id','financial_information']);
const directId=new Set(['phone','email','student_id']);
const actions={
 credential:'Remove the secret. If it was exposed, consider rotating it separately.',payment_card:'Remove the card number.',national_id:'Remove the complete identifier.',bank_account:'Remove account details.',date_of_birth:'Remove the exact date.',address:'Remove street-level details.',phone:'Remove the phone number unless the verified recipient requires it.',email:'Remove the email address unless necessary for the recipient.',student_id:'Remove the student identifier.',name:'Replace the individual’s name.',location:'Generalize location if it is not necessary.',organization:'Review whether the affiliation is necessary.',ip_address:'Mask the IP address if it is not needed.',user_path:'Mask the personal account component while retaining the relevant file path.',transaction_id:'Remove the identifying reference unless needed.',
 record_id:'Remove the private record identifier.',social_handle:'Remove the personal social profile unless it is intended for sharing.',network_id:'Mask the device or network identifier.',health_information:'Remove private health details unless essential for an appropriate recipient.',financial_information:'Remove exact personal income, debt or balance unless required.'
};
const romanActions={
 credential:'Secret ya credential hata dein. Expose hua ho to rotation consider karein.',payment_card:'Card number hata dein.',national_id:'Poora shanakhti number hata dein.',bank_account:'Bank account details hata dein.',date_of_birth:'Exact birth date hata dein.',address:'Ghar ka exact pata hata dein.',phone:'Agar zaroori nahi hai to phone number hata dein.',email:'Agar zaroori nahi hai to email hata dein.',student_id:'Student identifier hata dein.',name:'Asli naam ki jagah general role use karein.',location:'Ghair zaroori location ko general karein.',organization:'Affiliation ki zaroorat review karein.',ip_address:'Ghair zaroori IP address mask karein.',user_path:'Personal username mask karein; file path ka useful hissa rehne dein.',transaction_id:'Ghair zaroori reference hata dein.',record_id:'Private record identifier hata dein.',social_handle:'Personal social handle mask karein.',network_id:'Device ya network identifier mask karein.',health_information:'Private health details sirf zaroori aur munasib recipient ko dein.',financial_information:'Salary, balance aur qarz ki exact rakam sirf zaroorat par share karein.'
};
const urduActions={
 credential:'خفیہ معلومات ہٹائیں۔ اگر افشا ہو چکی ہیں تو انہیں تبدیل کرنے پر غور کریں۔',payment_card:'کارڈ نمبر ہٹائیں۔',national_id:'شناختی نمبر ہٹائیں۔',bank_account:'بینک اکاؤنٹ کی تفصیلات ہٹائیں۔',date_of_birth:'مکمل تاریخ پیدائش ہٹائیں۔',address:'گھر کا مکمل پتہ ہٹائیں۔',phone:'غیر ضروری فون نمبر ہٹائیں۔',email:'غیر ضروری ای میل ہٹائیں۔',student_id:'طالب علم کا شناختی نمبر ہٹائیں۔',name:'اصل نام کی جگہ عمومی تعارف استعمال کریں۔',location:'غیر ضروری مقام کو عمومی بنائیں۔',organization:'ادارے کی تفصیل صرف ضروری صورت میں رکھیں۔',ip_address:'غیر ضروری آئی پی پتہ ہٹائیں۔',user_path:'ذاتی یوزر نام چھپائیں۔',transaction_id:'غیر ضروری حوالہ نمبر ہٹائیں۔',record_id:'ذاتی ریکارڈ کا نمبر ہٹائیں۔',social_handle:'ذاتی سوشل میڈیا شناخت ہٹائیں۔',network_id:'ڈیوائس یا نیٹ ورک شناخت ہٹائیں۔',health_information:'صحت کی نجی تفصیل صرف متعلقہ شخص کو ضرورت کے مطابق دیں۔',financial_information:'اپنی آمدنی، تنخواہ یا قرض کی اصل رقم صرف ضرورت کے مطابق شیئر کریں۔'
};
export function reviewLanguage(text){
 const arabic=(text.match(/\p{Script=Arabic}/gu)||[]).length;
 const latin=(text.match(/\p{Script=Latin}/gu)||[]).length;
 if(arabic>=10&&arabic>=latin*0.25)return 'urdu';
 const cues=(text.match(/\b(?:mera|meri|mery|mere|mujhe|mujhy|hai|hain|kaise|kesay|kyun|krna|karty|karti|kya|aap|karun|hota|hoti|ha|sath|bata|chahiye)\b/gi)||[]).length;
 return cues>=3?'roman':'english';
}
const aliases=/\[[A-Z_]+-(?:D\d{2}-)?\d{3,5}\]/g;
const maskToken='\\[[A-Z_]+-(?:D\\d{2}-)?\\d{3,5}\\]';
const privateLabel='(?:(?:my|the|his|her|their|our|meri|mera|mere)\\s+)?(?:full\\s+name|name|naam|nam|student[ _-]?id|roll[ _-]?(?:no\\.?|number)|(?:personal\\s+|work\\s+)?email(?:\\s+address)?|phone(?:\\s+number)?|mobile(?:\\s+number)?|WhatsApp(?:\\s+number)?|CNIC|passport(?:\\s+number)?|address|home address|bank account(?:\\s+number)?|account number|DOB|date of birth|employee ID|patient ID|نام|میرا نام|میرا پتہ|میرا شناختی نمبر|شناختی نمبر|رول نمبر|فون نمبر|ای میل|اکاؤنٹ نمبر|پتہ|تاریخ پیدائش)';
const disclosure=new RegExp('^'+privateLabel+'\\s*(?:is|are|hai|ہیں|ہے|[:=])?\\s*'+maskToken+'(?:\\s*(?:hai|ہے|ہیں))?\\s*[.!?۔،,;]*$','iu');
function onlyDisclosure(sentence){
 const parts=sentence.trim().split(/\s*[,،;]\s*(?=(?:and\s+|aur\s+|اور\s+)?(?:my|the|his|her|their|our|meri|mera|mere|نام|میرا|رول|شناختی|فون|ای میل)\b)|\s+(?:and|aur|اور)\s+(?=(?:my|the|his|her|their|our|meri|mera|mere|نام|میرا|رول|شناختی|فون|ای میل)\b)/iu);
 return parts.length>0&&parts.every(p=>disclosure.test(p.replace(/^\s*(?:and|aur|اور)\s+/iu,'')));
}
// Deletion-only prose adjustments. Technical and ambiguous clauses remain masked,
// not rewritten. Never change negation, promises, facts or the underlying question.
export function rewriteLocally(masked){
 if(!masked.match(aliases))return masked;
 // Split only at
 // clear punctuation or newlines while keeping every original character.
 const parts=masked.split(/(?<=[.!?۔])(?=\s|$)|(?<=\n)/u);
 let changed=false;
 const out=[];
 for(const part of parts){
  const lead=part.match(/^\s*/u)?.[0]||'',tail=part.match(/\s*$/u)?.[0]||'',body=part.trim();
  if(!body){out.push(part);continue}
  if(onlyDisclosure(body)){changed=true;continue}
  // Greeting + identity-only phrase: keep greeting.
  const greeting=body.match(/^(Hi|Hello|Hey|Assalamualaikum|السلام علیکم)\s*[,،]\s*(.*)$/iu);
  if(greeting&&onlyDisclosure(greeting[2])){out.push(lead+greeting[1]+(greeting[1].includes('السلام')?'۔':'.')+tail);changed=true;continue}
  // Identity clause followed by a real, safe statement; preserve the rest verbatim.
  const intro=body.match(/^(?:my\s+(?:full\s+)?name\s+is\s+\[NAME-(?:D\d{2}-)?\d{3,5}\]|mera\s+(?:naam|nam|name)\s+\[NAME-(?:D\d{2}-)?\d{3,5}\]\s+hai)\s*[,،]?\s+(?:and|aur)\s+((?:I\b|I['’]m\b|main\b|mein\b)[\s\S]+)$/iu);
  if(intro){out.push(lead+intro[1].replace(/^i\b/,'I')+tail);changed=true;continue}
  const greetingIntro=body.match(/^(Hi|Hello|Hey|Assalamualaikum)[,]\s+(?:my name is|mera naam)\s+\[NAME-(?:D\d{2}-)?\d{3,5}\](?:\s+hai)?[,،]\s*((?:I\b|main\b|mein\b)[\s\S]+)$/iu);
  if(greetingIntro){out.push(lead+greetingIntro[1]+'. '+greetingIntro[2]+tail);changed=true;continue}
  // Remove a redundant credential value in parentheses only in statements that
  // explicitly describe exposure/removal, never remove the action itself.
  if(/\b(?:exposed|leaked|removed|rotated|revoked)\b/iu.test(body)&&/\b(?:API key|access token|password|credential)\s*\(\[CREDENTIAL-(?:D\d{2}-)?\d{3,5}\]\)/iu.test(body)){
   const replaced=body.replace(/(\b(?:API key|access token|password|credential))\s*\(\[CREDENTIAL-(?:D\d{2}-)?\d{3,5}\]\)/giu,'$1');
   out.push(lead+replaced+tail);changed=true;continue
  }
  out.push(part);
 }
 if(!changed)return masked;
 const result=out.join('').replace(/^[ \t\n]+|[ \t\n]+$/gu,'').replace(/\n{3,}/g,'\n\n');
 return result.trim()?result:masked;
}
const contextRules=[
 {id:'rare_role',label:'Rare or unique personal characteristic',action:'A unique role, small group, exact age or unusual combination of characteristics may identify someone even without a name.',severity:'medium',when:t=>/\b(?:i am the only|i was the only|the only (?:student|employee|person|doctor|developer|participant)|only one (?:student|employee|person)|i am one of (?:two|three|four|five)|i am \d{1,2} years old)\b/iu.test(t)},
 {id:'location_time',label:'Specific event or time/location combination',action:'Review exact dates, times and local locations that could expose a person’s whereabouts.',severity:'medium',when:t=>/\b(?:at \d{1,2}:\d{2} (?:today|tomorrow|tonight)|(?:ceremony|appointment|meeting|interview|exam) (?:is )?at \d{1,2}:\d{2}|i will be at|my location is)\b/iu.test(t)},

 {id:'identity_linkage',label:'Combined identity clues',action:'Consider removing unnecessary affiliations, roles, locations or personal references that could identify someone in combination.',severity:'medium',when:(text,spans)=>new Set(spans.flatMap(s=>s.overlap_categories).filter(c=>['name','student_id','organization','location','address','record_id','social_handle'].includes(c))).size>=2},
 {id:'affiliation_context',label:'Affiliation or role context',action:'An institution, employer or unusual role combined with other details can identify you. Keep only what the audience needs.',severity:'medium',when:(text,spans)=>/\b(?:student at|study(?:ing)? at|work(?:ing)? at|employee at|employed by|based in|live in|from the city of|university|department|campus)\b/iu.test(text)&&spans.some(s=>['name','student_id','phone','email','location','address','record_id'].includes(s.category))},
 {id:'routine',label:'Personal routine or itinerary',action:'Review exact travel dates, departure times, routine locations and access details before public sharing.',severity:'medium',when:t=>/\b(?:every (?:morning|night|day at)|my flight (?:leaves|departs)|my train (?:leaves|departs)|i will be (?:away|out of town)|home (?:will be|is) empty|i usually leave|my daily routine)\b/iu.test(t)},
 {id:'health_context',label:'Personal health context',action:'Health information may be sensitive; share it only when necessary with an appropriate recipient. The draft is not automatically stripped of medical meaning.',severity:'medium',when:t=>/\b(?:i (?:was|have been) diagnosed|my diagnosis|my medical records|my prescription|i take (?:medication|medicine)|my blood test|my therapist)\b|(?:مجھے\s+(?:بیماری|دوا)|میری\s+میڈیکل\s+رپورٹ)/iu.test(t)},
 {id:'financial_context',label:'Personal financial context',action:'Check whether salary, income, balance, debt or financial details need to be disclosed.',severity:'medium',when:t=>/\b(?:my (?:salary|income|bank balance|credit score|debt|monthly earnings)|i earn (?:rs\.?|pkr|usd|\$|\d)|mera (?:balance|salary|qarz))\b|(?:میری\s+تنخواہ|میرے\s+اکاؤنٹ\s+میں)/iu.test(t)},
 {id:'confidential',label:'Confidential or internal material',action:'Check authorization for internal, private, non-public, client or confidential details before external sharing.',severity:'high',when:t=>/\b(?:strictly confidential|confidential (?:document|report|agreement|information)|internal use only|not for (?:public|external) (?:sharing|release|distribution)|private (?:conversation|messages|staff records)|NDA[- ]protected|proprietary customer data)\b/iu.test(t)},
 {id:'log_context',label:'Technical log or configuration context',action:'Inspect stack traces, logs and configuration for unknown tokens, private hostnames, usernames and file paths. Do not remove necessary technical symptoms.',severity:'medium',when:t=>/\b(?:BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|Authorization:|Set-Cookie:|ConnectionString\s*=|DATABASE_URL\s*=|stack trace\s*[:\n]|\.env file contents|session cookie)\b/iu.test(t)},
 {id:'attachments',label:'Possibly embedded personal information',action:'Screenshots, document metadata, photos or attachments may contain private information not visible to text-only review.',severity:'medium',when:t=>/\b(?:attached (?:passport|id card|bank statement|medical report|personal screenshot)|screenshot of my (?:account|dashboard|email|profile)|photo of my (?:passport|id|license))\b/iu.test(t)}
];
function contextFor(text,spans,audience){
 return contextRules.filter(r=>r.when(text,spans)&&(audience==='public'||audience==='ai'||r.id==='confidential')).map(({id,label,action,severity})=>({id,label,action,severity}));
}
export function quickReview(text,audience='public',manual=[]){
 if(typeof text!=='string'||!text.trim())throw new Error('Paste a draft before starting a review.');
 if(text.length>MAX_DRAFT)throw new Error('Keep your draft at or below 3,500 characters.');
 if(!Object.hasOwn(AUDIENCES,audience))throw new Error('Select a valid audience.');
 
 const {purpose,recipient}=AUDIENCES[audience];
 const bundle=scanBundle([{text,manual,kind:'text'}],{purpose,recipient});
 const doc=bundle.docs[0],counts=new Map();
 for(const sp of doc.spans)for(const cat of sp.overlap_categories)counts.set(cat,(counts.get(cat)||0)+1);
 const ordered=[...counts].sort(([a],[b])=>categories[b].weight-categories[a].weight);
 const contextual=contextFor(text,doc.spans,audience);
 const high=ordered.filter(([cat])=>alwaysHigh.has(cat)||(directId.has(cat)&&['public','ai'].includes(audience))).length;
 const highContext=contextual.some(f=>f.severity==='high');
 const score=high?Math.max(5,45-(high-1)*6-Math.min(16,doc.spans.length-1)*2-(highContext?4:0)):
 highContext?45:ordered.length||contextual.length?Math.max(50,77-Math.max(0,ordered.length-1)*6-Math.min(10,Math.max(0,doc.spans.length-1))-Math.min(12,contextual.length*4)):90;
 const verdict=score<50?'Hold':score<80?'Revise':'Ready for human review';
 let output=rewriteLocally(doc.sanitized);
 // Fail closed if prose cleanup unexpectedly exposes a supported value or joins
 // syntax in a way that creates a new pattern. Preserve masking rather than guess.
 if(output!==doc.sanitized&&detect(output.replace(aliases,'[REDACTED]')).some(s=>!doc.spans.some(x=>x.value===s.value)))output=doc.sanitized;
 const language=reviewLanguage(text), selected=language==='urdu'?urduActions:language==='roman'?romanActions:actions;
 const summary=language==='urdu'?(score<50?'مسودے میں نجی یا حساس معلومات ہیں۔ شیئر کرنے سے پہلے غیر ضروری تفصیلات ہٹائیں اور خود تصدیق کریں۔':score<80?'کچھ معلومات کی رازداری کے لحاظ سے مزید جانچ ضروری ہے۔':'کوئی معروف حساس نمونہ نہیں ملا۔ شیئر کرنے سے پہلے مکمل متن خود چیک کریں۔'):
 language==='roman'?(score<50?'Draft mein private ya sensitive maloomat hain. Share karnay se pehle ghair zaroori details hata dein aur khud verify karein.':score<80?'Kuch details ki privacy review zaroori hai. Share karnay se pehle context check karein.':'Koi supported sensitive pattern detect nahi hua. Phir bhi original context check karein.'):
 score<50?'The original draft contains sensitive information or confidential context. Review unnecessary details before sharing.':
 score<80?'The original draft contains contextual details worth a careful review. Consider the intended audience.':'No supported sensitive patterns were found. Check unlabelled names and indirect clues before sharing.';
 return {score,verdict,summary,findings:ordered.map(([category,count])=>({category,label:categories[category].label,action:selected[category]||actions[category]||categories[category].recommendation,count})),contextual,output,maskedDraft:doc.sanitized,maskedCount:doc.spans.length,mode:'local',language,method:output===doc.sanitized?'masked':'conservative rewrite'};
}
export const SAMPLE='Hi, my name is Ahmed Khan.\nMy student ID is CS-2026-1842.\nMy email is ahmed1842@example.com.\n\nMy C++ program crashes while reading a UTF-8 CSV file whenever the last row is blank. Removing the blank row fixes the issue.\n\nHow can I handle empty rows without crashing my program?';
