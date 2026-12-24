/* PrivScope local engine. Raw text never leaves this execution boundary. */
export const VERSION = "1.0.0";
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
  transaction_id:{weight:11,label:"Transaction or case reference",recommendation:"Remove transaction identifiers unless submitting to the authenticated support channel."}
});
const secret = new Set(["credential","payment_card","national_id","bank_account","address","date_of_birth"]);
const quasi = new Set(["name","location","organization","date_of_birth","address","student_id","user_path"]);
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
  return s.trim().length>0 && !/^(?:\*+|x{3,}|redacted|masked|none|null|undefined|<[^>]+>|\$\{[^}]+\}|process\.env\..+|os\.environ.+|YOUR_[A-Z_]+|YOUR-.+|\[REDACTED\])$/i.test(s);
}
// Bounded regular expressions. Explicit prefixes for contextual fields avoid
// treating ordinary prose as personal information. Unicode labels need manual review.
const patterns = [
  ["name", /\b(?:my name is|mera naam)[ \t]+([\p{L}'-]+(?:[ \t]+[\p{L}'-]+){0,2})(?=[,.\n!?]|$)/gdiu,1],
  ["student_id", /\b(?:student[ _-]?id|roll[ _-]?(?:no|number))\s+(?:is|hai)\s+([A-Z0-9-]{4,30})\b/gdi,1],
  ["credential", /\b(?:api[ _-]?key|password|token)\s*\(([^()\n]{4,256})\)/gdi,1],
  ["address", /\b(?:residence at|address is|live at)\s+(\d{1,6}\s+[^.!?\n]{3,100})/gdi,1],
  ["credential", /-----BEGIN (?:[A-Z0-9 ]{0,45} )?PRIVATE KEY-----[\s\S]{1,24000}?-----END (?:[A-Z0-9 ]{0,45} )?PRIVATE KEY-----/gd,0],
  ["credential", /\b(?:AIza[0-9A-Za-z_-]{30,45}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|sk-(?:proj-)?[A-Za-z0-9_-]{20,255}|xox[baprs]-[A-Za-z0-9-]{10,255})\b/gd,0],
  ["credential", /\beyJ[A-Za-z0-9_-]{5,1000}\.[A-Za-z0-9_-]{5,4000}\.[A-Za-z0-9_-]{5,1000}\b/gd,0],
  ["credential", /\bBearer[ \t]+([A-Za-z0-9._~+\/=-]{8,1000})/gdi,1,liveValue],
  ["credential", /(?:\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|client[_ -]?secret|secret[_ -]?key|password|passwd|pwd|otp|pin|cvv)\b)["']?[ \t]*[:=][ \t]*"([^"\r\n]{3,256})"/gdi,1,liveValue],
  ["credential", /(?:\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|client[_ -]?secret|secret[_ -]?key|password|passwd|pwd|otp|pin|cvv)\b)["']?[ \t]*[:=][ \t]*'([^'\r\n]{3,256})'/gdi,1,liveValue],
  ["credential", /(?:\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|client[_ -]?secret|secret[_ -]?key|password|passwd|pwd|otp|pin|cvv)\b)["']?[ \t]*[:=][ \t]*(?!["'])([^\s"'<>;,{}]{3,256})/gdi,1,liveValue],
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
const PRIORITY=["credential","national_id","bank_account","email","phone","student_id","payment_card","date_of_birth","ip_address","user_path","transaction_id","name","address","location","organization"];

function normalize(category,value) {
  const raw=value.normalize("NFKC").trim();
  if(["email","student_id","name","organization","location","address"].includes(category)) return raw.toLowerCase().replace(/\s+/g," ");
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
  for(const [cat,re,idx,validate] of patterns){
    re.lastIndex=0;
    for(const m of text.matchAll(re)){
      const range=m.indices[idx]; if(!range) continue;
      let [start,end]=range;
      while(start<end&&/\s/.test(text[start]))start++;
      while(end>start&&/\s/.test(text[end-1]))end--;
      const value=text.slice(start,end);
      if(!value||!liveValue(value)||(validate&&!validate(value)))continue;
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

export function scanBundle(documents,opts={}){
  const options=cleanOptions(opts);
  if(!Array.isArray(documents)||documents.length<1||documents.length>limits.docs)throw new Error("Add between 1 and 12 documents.");
  if(documents.some(d=>typeof d.text!=="string"||!kinds.has(d.kind||"text")))throw new Error("Invalid document.");
  if(documents.reduce((a,d)=>a+d.text.length,0)>limits.bundleChars)throw new Error("Bundle exceeds 200,000 characters.");
  if(documents.every(d=>!d.text.trim()))throw new Error("Add content to at least one document.");
  const registry=new Map(),counters={},docs=[];
  const detected=documents.map(d=>detect(d.text,d.manual||[]));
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
