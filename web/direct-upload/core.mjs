/* PrivScope local engine. Raw text never leaves this execution boundary. */
export const VERSION = "1.1.1";
export const limits = Object.freeze({docs:12,docChars:60000,bundleChars:200000,signals:500,occurrences:10000});
export const categories = Object.freeze({
  credential:{weight:30,label:"Credentials or authentication material",recommendation:"Never share passwords, active access tokens or private keys. Rotate exposed credentials according to the owner's procedures."},
  payment_card:{weight:24,label:"Payment-card number",recommendation:"Remove card numbers; use approved payment channels and a masked reference when needed."},
  bank_account:{weight:19,label:"Bank-account details",recommendation:"Remove account or IBAN details unless the verified workflow explicitly requires them."},
  national_id:{weight:22,label:"Government identity number",recommendation:"Remove the complete identifier; use a verified official channel when legally required."},
  student_id:{weight:12,label:"Student identifier",recommendation:"Replace student identifiers with a task-local label."},
  email:{weight:10,label:"Email address",recommendation:"Replace personal or work email addresses with task-local labels."},
  phone:{weight:10,label:"Phone number",recommendation:"Remove phone numbers unless contact information is essential to the verified task."},
  name:{weight:8,label:"Name",recommendation:"Use a local pseudonym or role description and review unmarked names manually."},
  address:{weight:18,label:"Address",recommendation:"Remove street-level addresses or reduce detail to the permitted geographic level."},
  ip_address:{weight:8,label:"IP address",recommendation:"Use a documentation-range address or token when actual network topology is unnecessary."},
  user_path:{weight:10,label:"Personal filesystem path",recommendation:"Replace the account-specific path component while retaining relevant filename or code structure."},
  date_of_birth:{weight:14,label:"Date of birth",recommendation:"Remove exact dates of birth and prefer an age band only if necessary."},
  location:{weight:6,label:"Location",recommendation:"Use a coarse location only when the task requires it."},
  organization:{weight:6,label:"Organization",recommendation:"Remove specific affiliation unless needed for the task."},
  transaction_id:{weight:11,label:"Transaction or case reference",recommendation:"Remove transaction identifiers unless submitting to the authenticated support channel."},
  record_id:{weight:15,label:"Personal record identifier",recommendation:"Remove employee, patient, customer, insurance or other identifying record numbers."},
  social_handle:{weight:9,label:"Personal social profile",recommendation:"Remove the profile handle unless the intended audience needs it."},
  network_id:{weight:10,label:"Device or network identifier",recommendation:"Mask device addresses and identifiers unless essential for verified troubleshooting."},
  health_information:{weight:20,label:"Private health information",recommendation:"Share sensitive health details only with an appropriate recipient and when necessary."},
  financial_information:{weight:14,label:"Private financial information",recommendation:"Remove exact personal income, salary, debt or balance unless essential to the intended recipient."}
});
const secret = new Set(["credential","payment_card","national_id","bank_account","address","date_of_birth","health_information","record_id","financial_information"]);
const quasi = new Set(["name","location","organization","date_of_birth","address","student_id","user_path","social_handle","record_id"]);
const purposes = new Set(["public_post","ai_debugging","ai_document_review","support_request","academic_feedback"]);
const recipients = new Set(["public","external_ai","verified_support","trusted_collaborator"]);
const kinds = new Set(["text","code","log","data"]);

export function luhn(s) {
  const d=s.replace(/[ -]/g,"");
  if (!/^\d{13,19}$/.test(d) || /^([0-9])\1+$/.test(d)) return false;
  let sum=0, double=false;
  for(let i=d.length-1;i>=0;i--){let n=Number(d[i]);if(double){n*=2;if(n>9)n-=9;}sum+=n;double=!double;}
  return sum%10===0;
}
export function ibanValid(s) {
  const v=s.replace(/\s+/g,"").toUpperCase();
  if(!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(v)) return false;
  let mod=0;
  for(const ch of v.slice(4)+v.slice(0,4)){const n=/[A-Z]/.test(ch)?String(ch.charCodeAt(0)-55):ch;for(const digit of n)mod=(mod*10+Number(digit))%97;}
  return mod===1;
}
function validIPv4(s) {
  return s.split(".").length===4 && s.split(".").every(x=>/^\d{1,3}$/.test(x)&&Number(x)<=255);
}
function liveValue(s) {
  return s.trim().length>0 && !/^(?:\[[A-Z_]+-(?:D\d{2}-)?\d{3,5}\]|\*+|x{3,}|redacted|masked|none|null|undefined|<[^>]+>|\$\{[^}]+\}|process\.env\..+|os\.environ.+|YOUR_[A-Z_]+|YOUR-.+|\[REDACTED\])$/i.test(s);
}
// Normalizing only a scan view preserves original UTF-16 offsets for masking.
function scanView(text){
  let normalized="",map=[];
  let cursor=0;
  for(const ch of text){
    const start=cursor;cursor+=ch.length;
    if(/[\u200B\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/u.test(ch))continue;
    const code=ch.codePointAt(0);
    let value=code>=0x660&&code<=0x669?String(code-0x660):code>=0x6f0&&code<=0x6f9?String(code-0x6f0):ch.normalize("NFKC").replace(/[‐‑‒–—−]/gu,"-");
    normalized+=value;for(let i=0;i<value.length;i++)map.push([start,cursor]);
  }
  return {text:normalized,map};
}
function nameValue(v){
  const t=v.trim().toLowerCase().replace(/[.!?۔,،]+$/u,'');
  return !/^(?:hai|hain|is|are|unknown|not available|anonymous|redacted|masked|ہے|ہیں|نامعلوم|n\/a|me|here|test|public|code)$/iu.test(t)&&/[\p{L}]/u.test(t);
}
function likelyPerson(v){return nameValue(v)&&! /\b(?:computer|science|software|engineer|developer|student|learner|manager|doctor|dentist|teacher|professor|designer|analyst|director|fast|full|stack|front|back|end|university|college|school|team|founder|chief|officer|financial|senior|junior|project|data|security|marketing|human|resources|american|pakistani|muslim|support|service|customer|product|business|technical|national|certified|medical|civil|mechanical|graduate)\b/i.test(v)}
function idValue(v){return /\d/.test(v)&&/[A-Za-z\d]/.test(v)}
function phoneValue(v){const d=v.replace(/\D/g,"");return d.length>=7&&d.length<=15&&!/^(\d)\1+$/.test(d)&&!/^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}$/.test(v)}
function credentialValue(v){return liveValue(v)&&! /^(?:the|this|that|here|example|secret|password|passwords|private|public|not|was|has|removed|never|used|none|undefined|value|available|invalid|missing|stored)$/i.test(v.trim().replace(/[.!?۔,،]+$/u,''))}
function coordinateValue(v){const [lat,lon]=v.split(/[,/]/).map(Number);return Number.isFinite(lat)&&Number.isFinite(lon)&&Math.abs(lat)<=90&&Math.abs(lon)<=180}
function ipv6Value(v){if(v.includes(":::"))return false;const parts=v.split("::");if(parts.length>2)return false;const groups=parts.flatMap(p=>p?p.split(":"):[]);return groups.every(g=>/^[0-9a-f]{1,4}$/i.test(g))&&(parts.length===2?groups.length>0&&groups.length<8&&(groups.length>=3||groups.some(g=>g.length===4)||v==="::1"):groups.length===8)}
function isObfuscatedEmail(v){return /(?:\[at\]|\(at\)|\{at\}|\s+at\s+)/i.test(v)&&/(?:\[dot\]|\(dot\)|\{dot\}|\s+dot\s+|\.)[ \t]*(?:com|org|net|edu|gov|io|pk|uk|example|invalid|test|info|dev|co)(?:$|\b)/i.test(v)}

// Bounded regular expressions. Explicit prefixes for contextual fields avoid
// treating ordinary prose as personal information. Unicode labels need manual review.
const patterns = [
  ["transaction_id", /\b(?:transaction|payment|refund|tracking|booking|ticket|case|order|receipt|reference)[ _-]?(?:id|number|no\.?|reference|code)\s+(?:is|hai)\s+([A-Z0-9][A-Z0-9/_-]{4,79})(?=\s*(?:hai\b|[,.;!?\n]|$))/gdi,1,idValue],
  ["record_id", /\b(?:customer|client|employee|staff|patient|medical record|member|insurance|application)[ _-]?(?:id|number|no\.?|reference)\s*["']?\s*[:=]\s*["']?([A-Z0-9][A-Z0-9/_-]{3,79})(?![A-Z0-9/_-])/gdi,1,idValue],
  ["social_handle", /\b(?:my\s+)?(?:Instagram|Snapchat|TikTok|Twitter|Telegram|Discord|social media)\s+(?:username|handle)\s*(?:is\s+|hai\s+|[:=]\s*)([A-Za-z0-9_](?:[A-Za-z0-9_.-]{1,30}[A-Za-z0-9_]))(?=\s*(?:hai\b|[,.;!?\n]|$))/gdi,1,(v)=>!/^(?:unknown|missing|private|public|none|hidden|not|removed)$/i.test(v)],
  ["network_id", /(?<![A-F0-9-])(?:[A-F0-9]{2}-){5}[A-F0-9]{2}(?![A-F0-9-])/gdi,0],
  ["date_of_birth", /\b(?:DOB|date\s*of\s*birth|birth\s*date|born on)\s*(?:is\s*|hai\s*|[:=]\s*)?((?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2}(?:,)?\s+\d{4})(?!\d)/gdi,1],
  ["address", /(?:^|[\n;])\s*(?:mailing|shipping|residential|postal)[ _-]?address\s*[:=]\s*([^\r\n;|]{5,150})/gdi,1],
  ["location", /\b(?:my hometown is|my current city is|my current location is|mera shehar)\s*(?:hai\s+|[:=]\s*)?([\p{L}][\p{L}'’-]*(?:[ \t]+[\p{L}][\p{L}'’-]*){0,5}?)(?=\s+(?:and|but|hai)\b|[,.;!?\n]|$)/gdiu,1,nameValue],
  ["organization", /\b(?:my employer is|my university is|my school is|my company is)\s+([\p{L}][\p{L}0-9&'’-]*(?:[ \t]+[\p{L}0-9&'’-]+){0,8}?)(?=\s+(?:and|but)\b|[,;!?\n]|\.(?:\s|$)|$)/gdiu,1,nameValue],
  ["health_information", /\b(?:my diagnosis is|my medical condition is|my blood type is|meri bimari)\s*(?:hai\s+|[:=]\s*)?([^.;!?\n]{2,100}?)(?=\s+(?:and|but|hai)\b|[.;!?\n]|$)/gdi,1,(v)=>!/^(?:unknown|none|not available|private|confidential|not disclosed|missing|normal)$/i.test(v)],
  ["financial_information", /\b(?:my (?:annual income|monthly income|net worth|loan balance|credit card balance|savings|rent|pension))\s*(?:is\s*|hai\s*|[:=]\s*)?((?:PKR|Rs\.?|USD|EUR|GBP|[$£€])?\s*\d[\d,]*(?:\.\d{1,2})?(?:\s*(?:PKR|USD|EUR|GBP|rupees?|dollars?))?)(?=[,.;!?\n]|\s+(?:hai|per|a month|annually|monthly|and)\b|$)/gdi,1],

  ["bank_account", /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}(?![A-Z0-9])/gd,0,ibanValid],
  ["bank_account", /\b[A-Z]{2}\d{2}(?:[ \t][A-Z0-9]{4}){2,7}(?:[ \t][A-Z0-9]{1,3})?(?![A-Z0-9])/gd,0,ibanValid],
  ["credential", /\b(?:api[ _-]?token|auth[ _-]?token|session[ _-]?token|token|private[ _-]?key)\s+(?:is|hai)\s+([A-Za-z0-9!@#$%^&*_.+/=-]{6,180}?)(?=[ \t]*[,;!?\n]|\.(?:\s|$)|\s+hai\b|$)/gdi,1,credentialValue],
  ["record_id", /\b(?:employee|staff|customer|client|patient|member|insurance)\s*(?:ID|number|no\.?)\s+([A-Z0-9][A-Z0-9/_-]{3,79})(?=\s*(?:hai\b|[,.!?;\n]|$))/gdi,1,idValue],

  ["name", /\bmy name is\s+([\p{L}'’-]+(?:[ \t]+[\p{L}'’-]+){0,3}?)(?=\s+(?:and|but|because|who|from|working|studying)\b|[,.!?\n]|$)/gdiu,1,nameValue],
  ["name", /\b(?:I am|I'm|I’m|this is)\s+([A-Z][a-z'’-]{1,24}(?:[ \t]+[A-Z][a-z'’-]{1,24}){1,2})(?=[,.!?\n]|\s+(?:and|but|from)\b|$)/gdu,1,likelyPerson],
  ["national_id", /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/gd,0],
  ["phone", /(?<![\d+])(?:\+1\d{10}|\+44\d{10}|\+91\d{10}|\+971\d{9}|\+61\d{9})(?!\d)/gd,0,phoneValue],
  ["financial_information", /\b(?:my (?:salary|income|bank balance|monthly earnings|debt)|mera (?:salary|balance|qarz))\s*(?:is\s*|hai\s*|[:=]\s*)?((?:PKR|Rs\.?|USD|EUR|GBP|[$£€])?\s*\d[\d,]*(?:\.\d{1,2})?(?:\s*(?:PKR|USD|EUR|GBP|rupees?|dollars?))?)(?=[,.;!?\n]|\s+(?:hai|per|a month|annually|monthly|and)\b|$)/gdi,1],
  ["financial_information", /(?:میری تنخواہ|میری آمدنی|میرے اکاؤنٹ میں)\s*(?:ہے\s*|[:=]\s*)?((?:Rs\.?|PKR)?\s*\d[\d,]*(?:\.\d{1,2})?(?:\s*روپے)?)(?=\s+(?:ہے|ہیں)|[۔،\n]|$)/gdu,1],

  // Explicit disclosure phrases in English, Roman Urdu and Urdu. Keep matches bounded.
  ["name", /\b(?:mera (?:naam|nam|name)|meri (?:naam|name))\s*(?:hai\s+|[:=]\s*)?([\p{L}'’-]+(?:[ \t]+[\p{L}'’-]+){0,3}?)(?=\s+hai\b|[,!?.\n]|$)/gdiu,1,nameValue],
  ["name", /(?:میرا\s+نام|میرا\s+اسم)\s+([\p{L}\p{M}]+(?:[ \t]+[\p{L}\p{M}]+){0,3}?)(?=\s+(?:ہے|ہیں)(?:\s|[۔،!?]|$)|[۔،\n]|$)/gdu,1,nameValue],
  ["name", /\b(?:my full name is|(?:my father's|my mother's|patient's) name is|this is Mr\.?|this is Ms\.?)\s+([\p{L}'’-]+(?:[ \t]+[\p{L}'’-]+){0,3}?)(?=[,.\n!?]|\s+and\b|$)/gdiu,1,nameValue],
  ["name", /(?:^|[\n;])\s*(?:پورا\s+نام|والد\s+کا\s+نام|مریض\s+کا\s+نام)\s*[:=]\s*([^\r\n;|،,]{2,100})/gdu,1,nameValue],
  ["student_id", /\b(?:student[ _-]?id|roll[ _-]?(?:number|no\.?)|admission[ _-]?(?:number|no\.?|id)|registration[ _-]?(?:number|no\.?|id)|matriculation[ _-]?(?:number|no\.?|id))\s*(?:is\s+|hai\s+|[:=]\s*)?([A-Z0-9][A-Z0-9/_-]{3,29})(?=\s*(?:hai\b|[,.!?;\n]|$))/gdi,1,idValue],
  ["student_id", /(?:رول\s*نمبر|طالب\s*علم\s*کا\s*شناختی\s*نمبر|رجسٹریشن\s*نمبر)\s*(?:ہے\s*|[:=]\s*)?([\p{L}\d][\p{L}\d/_-]{3,29})(?=\s*(?:ہے|[۔،\n]|$))/gdu,1,idValue],
  ["national_id", /\b(?:CNIC|NICOP|passport(?:\s*(?:number|no\.?|id))?|social\s*security(?:\s*number)?|SSN|tax\s*(?:ID|identification\s*number)|driver'?s\s*licen[cs]e(?:\s*(?:number|no\.?))?|national\s*(?:ID|identity\s*number))\s*(?:is\s+|hai\s+|[:=]\s*)?([A-Z\d][A-Z\d /-]{3,28}?)(?=[,.;!\n]|\s+hai\b|\s+and\b|$)/gdi,1,idValue],
  ["national_id", /(?:شناختی\s*کارڈ(?:\s*نمبر)?|شناختی\s*نمبر|پاسپورٹ\s*نمبر|قومی\s*شناختی\s*نمبر)\s*(?:ہے\s*|[:=]\s*)?([\p{L}\d][\p{L}\d /-]{3,28}?)(?=[۔،,;\n]|\s+ہے|$)/gdu,1,idValue],
  ["record_id", /\b(?:employee|staff|customer|client|patient|member|insurance|medical record|member policy|police report|invoice|enrollment|application)\s*(?:ID|number|no\.?|reference)\s*(?:is|hai|[:=])\s*([A-Z0-9][A-Z0-9/_-]{3,79})(?![A-Z0-9/_-])/gdi,1,idValue],
  ["record_id", /\b(?:MRN|UAN|VIN|IMEI|IMSI|employee_ID|patient_ID)\s*(?:is\s*|[:=]\s*)?([A-Z0-9][A-Z0-9-]{3,25})(?![A-Z0-9-])/gdi,1,idValue],
  ["email", /(?<![\p{L}\p{N}._%+-])[\p{L}\p{N}._%+-]{1,64}@[\p{L}\p{N}](?:[\p{L}\p{N}.-]{0,251}[\p{L}\p{N}])?\.[\p{L}]{2,63}(?!(?:[\p{L}\p{N}-]|\.[\p{L}\p{N}]))/gdiu,0],
  ["email", /(?<![\p{L}\p{N}._%+-])[\p{L}\p{N}._%+-]{1,64}\s*(?:\[at\]|\(at\)|\{at\}|\s+at\s+)\s*[\p{L}\p{N}-]{1,63}(?:\s*(?:\[dot\]|\(dot\)|\{dot\}|\s+dot\s+|\.)\s*[\p{L}\p{N}-]{2,63})+(?![\p{L}\p{N}])/gdiu,0,isObfuscatedEmail],
  ["phone", /(?<![\d+])(?:\+92|0092|0)\s*3\d{2}[ \t-]?\d{3}[ \t-]?\d{4}(?!\d)/gd,0],
  ["phone", /\b(?:phone(?:\s*number)?|mobile(?:\s*(?:number|no\.?))?|WhatsApp(?:\s*(?:number|no\.?))?|telephone|contact(?:\s*(?:number|no\.?))?|call me (?:at|on)|text me (?:at|on))\s*(?:is\s*|hai\s*|[:=]\s*)?(\+?\d[\d ().-]{5,25}\d)(?!\d)/gdi,1,phoneValue],
  ["phone", /(?:فون\s*(?:نمبر)?|موبائل\s*نمبر|واٹس\s*ایپ\s*نمبر|رابطہ\s*نمبر)\s*(?:ہے\s*|[:=]\s*)?(\+?\d[\d ().-]{5,25}\d)(?!\d)/gdu,1,phoneValue],
  ["phone", /(?<!\d)\(\d{3}\)[ \t]\d{3}-\d{4}(?!\d)/gd,0,phoneValue],
  ["bank_account", /\b(?:bank\s*account(?:\s*(?:number|no\.?))?|IBAN|account\s*(?:number|no\.?))\s*(?:is|hai|[:=])\s*([A-Z]{2}\d{2}(?:[ \t]?[A-Z0-9]){11,30}|\d(?:[ -]?\d){7,23})/gdi,1,(v)=>/^\d/.test(v)||ibanValid(v)],
  ["bank_account", /(?:بینک\s*اکاؤنٹ\s*نمبر|اکاؤنٹ\s*نمبر)\s*(?:ہے|[:=])\s*(\d(?:[ -]?\d){7,23})/gdu,1],
  ["date_of_birth", /\b(?:DOB|date\s*of\s*birth|birth\s*date|born on)\s*(?:is\s*|hai\s*|[:=]\s*)?(\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}|\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{4})(?!\d)/gdi,1],
  ["date_of_birth", /(?:تاریخ\s*پیدائش|پیدائش\s*کی\s*تاریخ)\s*(?:ہے|[:=])?\s*(\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4})(?!\d)/gdu,1],
  ["credential", /\b(?:gho_|ghu_|ghs_|ghr_|ghp_|github_pat_|gsk_|glpat-|hf_|npm_|pypi-|sk_live_|rk_live_|xox[baprs]-)[A-Za-z0-9_-]{18,255}\b/gd,0,liveValue],
  ["credential", /\b(?:api[ _-]?key|access[ _-]?token|secret[ _-]?key|password|passphrase|OTP|PIN|CVV|verification[ _-]?code)\s+(?:is|hai)\s+([A-Za-z0-9!@#$%^&*_.+/=-]{3,160}?)(?=[ \t]*[,;!?\n]|\.(?:\s|$)|\s+hai\b|$)/gdi,1,credentialValue],
  ["credential", /(?:اے\s*پی\s*آئی\s*کی|پاس\s*ورڈ|خفیہ\s*کوڈ|او\s*ٹی\s*پی)\s*(?:ہے|[:=])\s*([^\s،۔;]{3,128})/gdu,1,credentialValue],
  ["credential", /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s:@/]+:([^\s@/]+)@/gdi,1,liveValue],
  ["credential", /(?:[?&])(?:access_token|token|api_key|apikey|signature|sig|X-Amz-Signature|X-Goog-Signature|session_id|code)=([^&#\s]{8,512})/gdi,1,credentialValue],
  ["credential", /\b(?:Authorization\s*:\s*Basic\s+|session(?:id|_token)\s*[:=]\s*|client_secret\s*[:=]\s*)([A-Za-z0-9+\/_.=-]{8,512})/gdi,1,credentialValue],
  ["address", /\b(?:my home address is|my address is|I live at|my residence at|mera ghar|mera address|ghar ka pata)\s*(?:is\s*|hai\s*|[:=]\s*)?(\d{1,6}\s+[^.!?;\n]{3,100}?)(?=\s+hai\b|\s+and\b|[.!?;\n]|$)/gdi,1],
  ["address", /(?:میرا\s*پتہ|گھر\s*کا\s*پتہ|رہائشی\s*پتہ)\s*(?:ہے\s*|[:=]\s*)?([^۔؛\n]{4,150}?)(?=\s+ہے|[۔؛\n]|$)/gdu,1],
  ["location", /\b(?:GPS(?:\s+coordinates)?|coordinates|latitude\s*[,/]\s*longitude)\s*(?:is\s*|[:=]\s*)?(-?\d{1,2}\.\d{3,}\s*[,/]\s*-?\d{1,3}\.\d{3,})(?!\d)/gdi,1,coordinateValue],
  ["social_handle", /\b(?:my\s+)?(?:Instagram|Snapchat|TikTok|Twitter|Telegram|Discord|social media)\s*(?:username|handle|ID)?\s*(?:is\s*|hai\s*|[:=]\s*)?(@[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,30}[A-Za-z0-9_]))(?![\w-]|\.[A-Za-z0-9_])/gdi,1],
  ["social_handle", /\b(?:https?:\/\/)?(?:www\.)?(?:linkedin\.com\/in|instagram\.com|tiktok\.com\/@|twitter\.com|x\.com)\/?([A-Za-z0-9_.-]{3,100})(?=[/?#\s]|$)/gdi,1,(v)=>!['home','explore','reels','accounts','login','search','settings','status','intent','share','privacy','help','tos','i'].includes(v.toLowerCase())],
  ["network_id", /(?<![A-F0-9:])(?:[A-F0-9]{2}:){5}[A-F0-9]{2}(?![A-F0-9:])/gdi,0],
  ["ip_address", /(?<![\p{L}\p{N}:])(?:[A-F0-9]{1,4}:){2,7}[A-F0-9]{1,4}(?![\p{L}\p{N}:])/gdiu,0,ipv6Value],
  ["ip_address", /(?<![\p{L}\p{N}:])(?:[A-F0-9]{1,4}:){0,6}[A-F0-9]{0,4}::(?:[A-F0-9]{1,4}:){0,6}[A-F0-9]{0,4}(?![\p{L}\p{N}:])/gdiu,0,ipv6Value],
  ["user_path", /(?:[A-Z]:\/Users\/)([^\s/\\:"'<>|*?]{1,64})(?=\/)/gdi,1,(v)=>!["public","default","default user","all users"].includes(v.toLowerCase())],
  ["health_information", /(?:^|[\n;])\s*(?:diagnosis|medical condition|prescription|medication|blood type|medical result|تشخیص|بیماری|دوائی)\s*[:=]\s*([^\r\n;|]{2,120})/gdimu,1,(v)=>!/^(?:none|unknown|not available)$/i.test(v)],

  ["name", /\bmera naam[ \t]+([\p{L}'-]+(?:[ \t]+[\p{L}'-]+){0,2}?)(?=[ \t]+hai\b|[,.\n!?]|$)/gdiu,1,nameValue],
  ["student_id", /\b(?:student[ _-]?id|roll[ _-]?(?:no|number))[ \t]+([A-Z0-9][A-Z0-9-]{3,29})(?=[ \t]+hai\b)/gdi,1],
  ["name", /\b(?:my name is)[ \t]+([\p{L}'-]+(?:[ \t]+[\p{L}'-]+){0,2})(?=[,.\n!?]|$)/gdiu,1,nameValue],
  ["student_id", /\b(?:student[ _-]?id|roll[ _-]?(?:no|number))\s+(?:is|hai)\s+([A-Z0-9-]{4,30})\b/gdi,1],
  ["credential", /\b(?:api[ _-]?key|password|token)\s*\(([^()\n]{4,256})\)/gdi,1],
  ["address", /\b(?:residence at|address is|live at)\s+(\d{1,6}\s+[^.!?\n]{3,100})/gdi,1],
  ["credential", /-----BEGIN (?:[A-Z0-9 ]{0,45} )?PRIVATE KEY-----[\s\S]{1,24000}?-----END (?:[A-Z0-9 ]{0,45} )?PRIVATE KEY-----/gd,0],
  ["credential", /\b(?:AIza[0-9A-Za-z_-]{30,45}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|sk-(?:proj-)?[A-Za-z0-9_-]{20,255}|xox[baprs]-[A-Za-z0-9-]{10,255})\b/gd,0],
  ["credential", /\beyJ[A-Za-z0-9_-]{5,1000}\.[A-Za-z0-9_-]{5,4000}\.[A-Za-z0-9_-]{5,1000}\b/gd,0],
  ["credential", /\bBearer[ \t]+([A-Za-z0-9._~+\/=-]{8,1000})/gdi,1,liveValue],
  ["credential", /(?:\b(?:api[_ -]?(?:key|token|secret)|auth[_ -]?token|access[_ -]?token|refresh[_ -]?token|session[_ -]?token|client[_ -]?secret|secret[_ -]?key|private[_ -]?key|password|passwd|pwd|otp|pin|cvv)\b)["']?[ \t]*[:=][ \t]*"([^"\r\n]{3,256})"/gdi,1,liveValue],
  ["credential", /(?:\b(?:api[_ -]?(?:key|token|secret)|auth[_ -]?token|access[_ -]?token|refresh[_ -]?token|session[_ -]?token|client[_ -]?secret|secret[_ -]?key|private[_ -]?key|password|passwd|pwd|otp|pin|cvv)\b)["']?[ \t]*[:=][ \t]*'([^'\r\n]{3,256})'/gdi,1,liveValue],
  ["credential", /(?:\b(?:api[_ -]?(?:key|token|secret)|auth[_ -]?token|access[_ -]?token|refresh[_ -]?token|session[_ -]?token|client[_ -]?secret|secret[_ -]?key|private[_ -]?key|password|passwd|pwd|otp|pin|cvv)\b)["']?[ \t]*[:=][ \t]*(?!["'])([^\s"'<>;,{}]{3,256})/gdi,1,liveValue],
  ["credential", /(?:^|[\n;])(?:[ \t]*(?:password|passphrase|secret[_ -]?key|api[_ -]?key)[ \t]*:[ \t]*)([^"'\r\n;,{}]{3,256})/gdimu,1,liveValue],
  ["credential", /\b(?:OTP|verification[ _-]?code|one[- ]time[ _-]?password|security[ _-]?code)[ \t]*(?:is|[:=])[ \t]*(\d{4,8})(?!\d)/gdi,1],
  ["national_id", /(?<!\d)\d{5}-\d{7}-\d(?!\d)/gd,0],
  ["national_id", /\b(?:CNIC|national[ _-]?id|identity[ _-]?number)\b[ \t]*[:=][ \t]*(\d{13})(?!\d)/gdi,1],
  ["bank_account", /\bPK\d{2}[ \t]?[A-Z]{4}(?:[ \t]?\d{4}){4}(?![A-Z0-9])/gdi,0,ibanValid],
  ["bank_account", /\b(?:IBAN|bank[ _-]?account|account[ _-]?(?:no|number))\b[ \t]*[:=][ \t]*([A-Z]{2}\d{2}(?:[ \t]?[A-Z0-9]){11,30}|\d(?:[ -]?\d){7,23})/gdi,1,(v)=>/^\d/.test(v)||ibanValid(v)],
  ["email", /(?<![\p{L}\p{N}._%+-])[A-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Z0-9](?:[A-Z0-9.-]{0,251}[A-Z0-9])?\.[A-Z]{2,63}(?!(?:[A-Z0-9-]|\.[A-Z0-9]))/gdiu,0],
  ["phone", /(?<!\d)(?:\+92|0092|0)[ \t-]?3\d{2}[ \t-]?\d{7}(?!\d)/gd,0],
  ["phone", /(?<![\d+])\+[1-9]\d{0,2}[ \t-](?:\d[ \t-]?){6,12}\d(?!\d)/gd,0,(v)=>v.replace(/\D/g,"").length<=15],
  ["student_id", /(?<![A-Za-z0-9])\d{2}[FS]-?\d{4}(?![A-Za-z0-9])/gdi,0],
  ["student_id", /\b(?:student[ _-]?id|roll[ _-]?(?:no|number))\b[ \t]*[:=][ \t]*([A-Z0-9-]{4,30})(?![A-Z0-9-])/gdi,1],
  ["payment_card", /(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])/gd,0,luhn],
  ["name", /(?:^|[\n;])\s*(?:full[ _-]?name|student[ _-]?name|customer[ _-]?name|employee[ _-]?name|patient[ _-]?name|name|نام)\s*[:=][ \t]*([^\r\n;|,]{2,100})/gdimu,1],
  ["address", /(?:^|[\n;])\s*(?:home[ _-]?address|street[ _-]?address|billing[ _-]?address|address|پتہ)\s*[:=][ \t]*([^\r\n;|]{5,150})/gdimu,1],
  ["date_of_birth", /\b(?:DOB|date[ _-]?of[ _-]?birth|birth[ _-]?date)\b\s*[:=][ \t]*(\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4})(?!\d)/gdi,1],
  ["location", /(?:^|[\n;])\s*(?:city|location|hometown|شہر)\s*[:=][ \t]*([^\r\n;|,]{2,100})/gdimu,1],
  ["organization", /(?:^|[\n;])\s*(?:university|institution|employer|organization|organisation|company|school|ادارہ)\s*[:=][ \t]*([^\r\n;|]{2,120})/gdimu,1],
  ["transaction_id", /\b(?:transaction[ _-]?id|reference[ _-]?(?:id|number)|ticket[ _-]?id|case[ _-]?id|order[ _-]?id)\b[ \t]*[:=][ \t]*([A-Z0-9][A-Z0-9-]{4,79})(?![A-Z0-9-])/gdi,1],
  ["ip_address", /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/gd,0,validIPv4],
  ["user_path", /(?:\/home\/|\/Users\/|[A-Z]:\\Users\\)([^\s\/\\:"'<>|*?]{1,64})(?=[\/\\])/gdi,1,(v)=>!["public","default","default user","all users"].includes(v.toLowerCase())]
];
const PRIORITY=["credential","national_id","bank_account","health_information","financial_information","record_id","email","phone","student_id","payment_card","date_of_birth","network_id","ip_address","user_path","transaction_id","social_handle","name","address","location","organization"];

function normalize(category,value) {
  const raw=scanView(value).text.trim();
  if(category==="email")return raw.toLowerCase().replace(/(?:\s*(?:\[at\]|\(at\)|\{at\})\s*|\s+at\s+)/g,"@").replace(/(?:\s*(?:\[dot\]|\(dot\)|\{dot\})\s*|\s+dot\s+)/g,".").replace(/\s+/g,"");
  if(category==="social_handle")return raw.toLowerCase().replace(/^@/,"");
  if(["student_id","name","organization","location","address","record_id","network_id"].includes(category)) return raw.toLowerCase().replace(/\s+/g," ");
  if(["payment_card","national_id","bank_account"].includes(category)) return raw.replace(/[ -]/g,"").toUpperCase();
  if(category==="phone"){
    let v=raw.replace(/\D/g,"");
    if(v.startsWith("0092"))v=v.slice(2);
    if(/^03\d{9}$/.test(v))v="92"+v.slice(1);
    return v;
  }
  return raw;
}
export function detect(text,manual=[]){
  if(typeof text!=="string"||text.length>limits.docChars) throw new Error("Text exceeds the per-document limit.");
  const candidates=[];
  const view=scanView(text);
  for(const [cat,re,idx,validate] of patterns){
    re.lastIndex=0;
    for(const m of view.text.matchAll(re)){
      const range=m.indices[idx]; if(!range) continue;
      let [a,b]=range;
      while(a<b&&/\s/.test(view.text[a]))a++;
      while(b>a&&/\s/.test(view.text[b-1]))b--;
      const value=view.text.slice(a,b);
      if(!value||!liveValue(value)||(validate&&!validate(value)))continue;
      const start=view.map[a]?.[0],end=view.map[b-1]?.[1];
      if(start===undefined||end===undefined)continue;
      candidates.push({start,end,category:cat,method:"pattern"});
      if(candidates.length>limits.occurrences*2)throw new Error("Too many potential sensitive spans; split the document.");
    }
  }
  for(const m of manual){
    if(!Object.hasOwn(categories,m.category)||!Number.isInteger(m.start)||!Number.isInteger(m.end)||m.start<0||m.end<=m.start||m.end>text.length||m.end-m.start>24000)throw new Error("Invalid manual annotation.");
    candidates.push({start:m.start,end:m.end,category:m.category,method:"manual"});
  }
  // Select higher-risk, longer hits first. Preserve all characters in overlapping
  // sensitive spans by extending the winning mask to the union.
  candidates.sort((a,b)=>a.start-b.start||b.end-a.end||PRIORITY.indexOf(a.category)-PRIORITY.indexOf(b.category));
  const groups=[];
  for(const span of candidates){
    const last=groups.at(-1);
    if(last&&span.start<last.end){last.end=Math.max(last.end,span.end);last.members.push(span);}
    else groups.push({start:span.start,end:span.end,members:[span]});
  }
  return groups.map(g=>{
    const ranked=g.members.slice().sort((a,b)=>Number(secret.has(b.category))-Number(secret.has(a.category))||PRIORITY.indexOf(a.category)-PRIORITY.indexOf(b.category)||(b.end-b.start)-(a.end-a.start));
    const chosen=ranked[0], methods=new Set(g.members.map(x=>x.method));
    return {start:g.start,end:g.end,category:chosen.category,method:methods.size>1?"mixed":chosen.method,value:text.slice(g.start,g.end),overlap_categories:[...new Set(g.members.map(x=>x.category))]};
  });
}

export function canRetain(cat,purpose,recipient){
  if(secret.has(cat)||recipient==="public"||purpose==="public_post")return false;
  if(purpose==="support_request"&&recipient==="verified_support")return ["transaction_id","organization"].includes(cat);
  if(purpose==="ai_debugging"&&recipient==="trusted_collaborator")return ["organization","ip_address"].includes(cat);
  if(recipient==="trusted_collaborator")return ["organization","location"].includes(cat);
  return false;
}

function cleanOptions(opts){
  const purpose=opts.purpose||"ai_debugging",recipient=opts.recipient||"external_ai",link_mode=opts.link_mode||"isolated";
  if(!purposes.has(purpose)||!recipients.has(recipient)||!["isolated","consistent"].includes(link_mode)) throw new Error("Invalid review settings.");
  const retain=new Set(opts.retain||[]);
  for(const c of retain) if(!Object.hasOwn(categories,c)||!canRetain(c,purpose,recipient)) throw new Error("The selected category cannot be retained for this purpose and recipient.");
  return {purpose,recipient,link_mode,retain};
}
const band=n=>n<2000?"small":n<20000?"medium":"large";
const fmt=(category,num)=>category.toUpperCase()+"-"+String(num).padStart(3,"0");

// Propagate identified exact values across a document bundle, even when a later
// occurrence lacks its original label. Match whole Unicode-boundary tokens only.
const propagateCategories=new Set(['credential','national_id','bank_account','email','phone','student_id','record_id','name','address','social_handle','user_path']);
function expandRepeatedValues(documents,detected){
  const known=new Map();
  for(const spans of detected)for(const span of spans){
    if(!propagateCategories.has(span.category)||span.value.length<4||span.value.length>256)continue;
    const value=scanView(span.value).text;
    if(value.length<4||value.length>256)continue;
    const key=span.category+"\0"+value.toLowerCase();
    if(!known.has(key)){
      if(known.size>=limits.signals)throw new Error("More than 500 distinct signals; split the bundle.");
      known.set(key,{value,category:span.category});
    }
  }
  if(!known.size)return detected;
  const entries=[...known.values()].sort((a,b)=>b.value.length-a.value.length||PRIORITY.indexOf(a.category)-PRIORITY.indexOf(b.category));
  // Single regex avoids a separate full-document scan for every known value.
  const escaped=entries.map(({value})=>value.replace(/[.*+?^${}()|[\]\\]/g,"\\$&"));
  const lookup=new Map();
  for(const e of entries){const k=e.value.toLowerCase();if(!lookup.has(k))lookup.set(k,e.category);}
  const re=new RegExp("(?<![\\p{L}\\p{N}])(?:"+escaped.join("|")+")(?![\\p{L}\\p{N}])","giu");
  return documents.map((doc,i)=>{
    const original=detected[i],out=original.slice(),view=scanView(doc.text);
    let cursor=0;
    for(const match of view.text.matchAll(re)){
      const start=view.map[match.index]?.[0],end=view.map[match.index+match[0].length-1]?.[1];
      if(start===undefined||end===undefined)continue;
      while(cursor<original.length&&original[cursor].end<=start)cursor++;
      if(cursor<original.length&&original[cursor].start<end)continue;
      const category=lookup.get(match[0].toLowerCase());if(!category)continue;
      out.push({start,end,category,method:"pattern",value:doc.text.slice(start,end),overlap_categories:[category]});
      if(out.length>limits.occurrences)throw new Error("Too many repeated sensitive spans; split the document.");
    }
    return out.sort((a,b)=>a.start-b.start||a.end-b.end);
  });
}

export function scanBundle(documents,opts={}){
  const options=cleanOptions(opts);
  if(!Array.isArray(documents)||documents.length<1||documents.length>limits.docs)throw new Error("Add between 1 and 12 documents.");
  if(documents.some(d=>typeof d.text!=="string"||!kinds.has(d.kind||"text")))throw new Error("Invalid document.");
  if(documents.reduce((a,d)=>a+d.text.length,0)>limits.bundleChars)throw new Error("Bundle exceeds 200,000 characters.");
  if(documents.every(d=>!d.text.trim()))throw new Error("Add content to at least one document.");
  const registry=new Map(),counters={},docs=[];
  const detected=expandRepeatedValues(documents,documents.map(d=>detect(d.text,d.manual||[])));
  for(const spans of detected)for(const sp of spans){if(options.retain.has(sp.category)&&sp.overlap_categories.some(c=>!options.retain.has(c)))throw new Error("An overlapping sensitive span prevents retaining this category. Disable retention and re-run the review.");}
  for(let i=0;i<documents.length;i++){
    const d=documents[i],id="D"+String(i+1).padStart(2,"0");
    const spans=detected[i],local=new Map(),localCounts={};
    let next=0,result="",protectedChars=0,retainedChars=0;
    const annotated=[];
    for(const sp of spans){
      const key=sp.category+"\u0000"+normalize(sp.category,sp.value);
      if(!registry.has(key)){
        counters[sp.category]=(counters[sp.category]||0)+1;
        registry.set(key,{alias:fmt(sp.category,counters[sp.category]),category:sp.category,document_ids:new Set(),occurrences:0,disposition:options.retain.has(sp.category)?"retained":"masked",methods:new Set()});
        if(registry.size>limits.signals)throw new Error("More than 500 distinct signals; split the bundle.");
      }
      const row=registry.get(key);row.document_ids.add(id);row.occurrences++;row.methods.add(sp.method);
      if(!local.has(key)){localCounts[sp.category]=(localCounts[sp.category]||0)+1;local.set(key,sp.category.toUpperCase()+"-"+id+"-"+String(localCounts[sp.category]).padStart(3,"0"));}
      const token=options.link_mode==="isolated"?local.get(key):row.alias;
      const replacement=row.disposition==="masked"?"["+token+"]":sp.value;
      result+=d.text.slice(next,sp.start)+replacement;
      if(row.disposition==="masked")protectedChars+=sp.end-sp.start;else retainedChars+=sp.end-sp.start;
      next=sp.end;
      annotated.push({...sp,alias:row.alias,token,disposition:row.disposition});
    }
    result+=d.text.slice(next);
    docs.push({id,title:d.title||id,kind:d.kind||"text",original:d.text,sanitized:result,spans:annotated,protectedChars,retainedChars,manual_review:!!d.reviewed});
  }
  const signals=[...registry.values()].map(r=>({alias:r.alias,category:r.category,document_ids:[...r.document_ids],occurrences:r.occurrences,disposition:r.disposition,method:r.methods.size===1?[...r.methods][0]:"mixed"}));
  if(signals.reduce((a,s)=>a+s.occurrences,0)>limits.occurrences)throw new Error("Too many total occurrences; split the bundle.");
  // Metadata is deliberately reconstructed field-by-field. The registry and raw spans
  // are never serialized to the server; document titles and exact text lengths are omitted.
  const metadata={purpose:options.purpose,recipient:options.recipient,link_mode:options.link_mode,
      documents:docs.map(d=>({id:d.id,kind:d.kind,size_band:band(d.original.length),manual_review:d.manual_review})),signals,use_ai:false,consent:false};
  return {docs,metadata,assessment:assessMetadata(metadata)};
}

function finding(code,severity,title,signals,explanation,recommendation,docs=[]){
  return {id:"R-"+code,severity,title,aliases:signals.map(s=>s.alias).sort(),documents:[...new Set([...docs,...signals.flatMap(s=>s.document_ids)])].sort(),explanation,recommendation};
}
export function assessMetadata(metadata){
  const {signals,documents,purpose,recipient,link_mode}=metadata;
  const retained=signals.filter(s=>s.disposition==="retained"),masked=signals.filter(s=>s.disposition==="masked");
  const risky=recipient==="public"||recipient==="external_ai"||purpose==="public_post",counts={},findings=[];
  for(const s of signals)counts[s.category]=(counts[s.category]||0)+s.occurrences;
  for(const cat of Object.keys(counts).sort()){
    const subset=signals.filter(s=>s.category===cat),remaining=subset.filter(s=>s.disposition==="retained");
    const severity=remaining.length?(cat==="credential"?"critical":secret.has(cat)||risky?"high":"medium"):"info";
    findings.push(finding("CATEGORY_"+cat.toUpperCase(),severity,categories[cat].label,subset,
      counts[cat]+" detected occurrence(s); "+remaining.reduce((a,s)=>a+s.occurrences,0)+" retained in the proposed output.",categories[cat].recommendation));
  }
  const linked=signals.filter(s=>s.document_ids.length>1),residual=linked.filter(s=>s.disposition==="retained"||link_mode==="consistent");
  if(linked.length)findings.push(finding("CROSS_DOCUMENT_REPEAT",residual.length?(risky?"high":"medium"):"info","Repeated identity signals across documents",linked,
    linked.length+" distinct value(s) repeat across documents; "+residual.length+" could remain linkable through retained values or consistent aliases.","Use document-isolated aliases unless the task explicitly needs cross-document correlation."));
  const qs=signals.filter(s=>quasi.has(s.category)),qr=retained.filter(s=>quasi.has(s.category));
  const qd=new Set(qs.flatMap(s=>s.document_ids)),qc=new Set(qs.map(s=>s.category)),rd=new Set(qr.flatMap(s=>s.document_ids)),rc=new Set(qr.map(s=>s.category));
  if(qc.size>=2&&qd.size>=2) {
    const remain=rc.size>=2&&rd.size>=2;
    findings.push(finding("COMBINED_CONTEXT",remain?(risky?"high":"medium"):"info","Combined contextual identification risk",qs,
      qc.size+" contextual categories span "+qd.size+" documents. "+rc.size+" retained categories span "+rd.size+" documents. Combined context can narrow identity; this is a heuristic, not a re-identification claim.",
      "Minimize combinations of affiliation, location, names and identifiers; manually assess who could link the documents."));
  }
  const unreviewed=documents.filter(d=>!d.manual_review).map(d=>d.id);
  if(unreviewed.length)findings.push(finding("MANUAL_REVIEW_REQUIRED","medium","Manual review not confirmed",[],unreviewed.length+" document(s) have not been marked as manually reviewed.","Inspect the entire original and sanitized document for names, addresses, non-English text and unmatched secrets.",unreviewed));
  if(!signals.length)findings.push(finding("NO_DETECTIONS","medium","No known patterns detected",[],"The supplied metadata contains no detected spans. Pattern checks do not establish that the contents are safe.","Verify context and manually mark sensitive spans before sharing."));
  const score=(list,links,extra)=>Math.min(100,list.reduce((a,s)=>a+categories[s.category].weight,0)+Math.min(20,4*links)+extra);
  const order={critical:0,high:1,medium:2,low:3,info:4};findings.sort((a,b)=>order[a.severity]-order[b.severity]||a.id.localeCompare(b.id));
  return {findings,category_counts:counts,before_index:score(signals,linked.length,qc.size>=2&&qd.size>=2?8:0),after_index:score(retained,residual.length,rc.size>=2&&rd.size>=2?8:0),
    total_occurrences:signals.reduce((a,s)=>a+s.occurrences,0),masked_occurrences:masked.reduce((a,s)=>a+s.occurrences,0),linked_aliases:linked.length,residual_linked_aliases:residual.length,
    reviewed_documents:documents.length-unreviewed.length,verdict:findings.some(f=>["critical","high"].includes(f.severity))?"hold":unreviewed.length||!signals.length||findings.some(f=>f.severity==="medium")?"review":"ready_for_human_review",
    limitations:["Pattern detection and manual annotations are incomplete; no guarantee of anonymity or safe disclosure.","Exposure index is a capped heuristic, not a calibrated probability or legal/compliance certification.","Cross-document repetition indicates linkability, not a proven match to a person. Unseen context may also identify someone.","The backend sees only category labels, aliases, disposition and aggregate metadata. It cannot inspect or validate original bytes.","Sanitized text may retain unrecognized sensitive information; always inspect it before external sharing."]};
}

export async function receipt(bundle){
  if(!globalThis.crypto?.subtle)throw new Error("Integrity receipt requires a secure browser context.");
  const documents=[];
  for(const doc of bundle.docs){
    const bytes=new TextEncoder().encode(doc.sanitized),digest=await crypto.subtle.digest("SHA-256",bytes);
    documents.push({id:doc.id,kind:doc.kind,sanitized_sha256:Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,"0")).join(""),masked_occurrences:doc.spans.filter(s=>s.disposition==="masked").length,reviewed:doc.manual_review});
  }
  return {schema_version:VERSION,generated_at:new Date().toISOString(),scope:"Sanitized outputs only; integrity hashes are not privacy guarantees.",purpose:bundle.metadata.purpose,recipient:bundle.metadata.recipient,link_mode:bundle.metadata.link_mode,documents,assessment:bundle.assessment};
}
