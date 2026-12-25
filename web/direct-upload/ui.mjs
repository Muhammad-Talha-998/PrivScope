import {scanBundle,categories,canRetain,limits,receipt} from "./core.mjs";
const $=id=>document.getElementById(id);
const element=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e;};
const state={documents:[],active:0,bundle:null,preview:0,retain:new Set(),revision:0,sample:false};
const cleanDoc=()=>({title:"Untitled document",kind:"text",text:"",manual:[],reviewed:false});
const SAMPLE=[
 {title:"Debug request · synthetic",kind:"log",text:"Name: Morgan Example\nEmail: morgan@example.test\nOrganization: Example Institute\nStudent ID: 26F-0123\n\nError: permission denied at /home/morgan/project/build.py:42\nIP address: 192.0.2.24\nAPI key: DEMO_PRIVATE_TOKEN_2026\nTask: explain why file access failed.",manual:[],reviewed:false},
 {title:"Support message · synthetic",kind:"text",text:"Email: morgan@example.test\nCity: Example City\nOrganization: Example Institute\nPhone: +92 300 1234567\nTransaction ID: DEMO-CASE-0159\n\nThe same build failed after I updated my package. Please review the error details.",manual:[],reviewed:false},
 {title:"Configuration · synthetic",kind:"code",text:"// Sample config. The values below are synthetic, nonfunctional fixtures.\nconst settings = {\n  email: 'morgan@example.test',\n  password: 'DEMO_ONLY_NOT_A_REAL_PASSWORD',\n  endpoint: '192.0.2.24',\n};\n// Runtime: Python 3.12",manual:[],reviewed:false}
];
function notice(message,kind="success"){
  $("alert").hidden=false;$("alert").className="notice "+kind;$("alert").textContent=message;
}
function clearNotice(){$("alert").hidden=true;$("alert").textContent="";}
function invalidate(){
  clearNotice();state.revision++;state.bundle=null;state.documents.forEach(d=>d.reviewed=false);
  renderAssessment();renderTabs();
}
function doc(){return state.documents[state.active]}
function syncEditor(){
  const d=doc();if(!d)return;
  $("doc-title").value=d.title;$("doc-kind").value=d.kind;$("source-text").value=d.text;
  $("char-count").textContent=d.text.length.toLocaleString()+" characters";
  $("manual-count").textContent=d.manual.length?d.manual.length+" manual annotation(s)":"No manual annotations";
  $("remove-doc").disabled=state.documents.length===1;
  $("add-document").disabled=state.documents.length>=limits.docs;
  $("bundle-count").textContent=state.documents.length+" / "+limits.docs;
}
function renderTabs(){
  const box=$("doc-tabs");box.replaceChildren();
  state.documents.forEach((d,i)=>{
    const b=element("button","doc-tab"+(i===state.active?" active":"")+(d.reviewed?" reviewed":""),"D"+String(i+1).padStart(2,"0")+" · "+d.title);
    b.type="button";b.title=d.title;b.setAttribute("aria-pressed",String(i===state.active));b.addEventListener("click",()=>{state.active=i;syncEditor();renderTabs();});box.append(b);
  });
  $("bundle-count").textContent=state.documents.length+" / "+limits.docs;
}
function resetDocs(data,sample=false){
  state.documents=data.map(d=>({...d,manual:[...(d.manual||[])]}));state.active=0;state.preview=0;state.sample=sample;
  $("purpose").value="ai_debugging";$("recipient").value="external_ai";$("link-mode").value="isolated";state.retain.clear();
  refreshRetention();invalidate();syncEditor();renderTabs();clearNotice();
  if(sample){runScan();notice("Loaded synthetic, nonfunctional sample data for a local demonstration.");}
}
function options(){return {purpose:$("purpose").value,recipient:$("recipient").value,link_mode:$("link-mode").value,retain:[...state.retain]};}
function refreshRetention(){
  const o=options(),box=$("retain-options");box.replaceChildren();
  for(const c of [...state.retain])if(!canRetain(c,o.purpose,o.recipient))state.retain.delete(c);
  const eligible=Object.keys(categories).filter(c=>canRetain(c,o.purpose,o.recipient));
  $("retention").hidden=eligible.length===0;
  for(const c of eligible){
    const lab=element("label"),input=document.createElement("input");input.type="checkbox";input.checked=state.retain.has(c);
    input.addEventListener("change",()=>{if(input.checked)state.retain.add(c);else state.retain.delete(c);invalidate();});
    lab.append(input,document.createTextNode(categories[c].label));box.append(lab);
  }
  $("mode-hint").textContent=o.link_mode==="isolated"?"Use different labels for the same detail across documents.":"Consistent aliases preserve relationships across documents, but the recipient can associate the same alias between files.";
}
function runScan({quiet=false}={}){
  try{state.bundle=scanBundle(state.documents,options());state.revision++;state.preview=Math.min(quiet?state.preview:state.active,state.bundle.docs.length-1);renderAssessment();renderTabs();if(!quiet)notice("Local review complete. Inspect the evidence and manually review each output.");return true;}
  catch(err){state.bundle=null;renderAssessment();notice(err.message,"error");return false;}
}
function setPill(el,cls,text){el.className="pill "+cls;el.textContent=text;}
function renderAssessment(){
  $("jump").hidden=!state.bundle;
  const b=state.bundle;
  if(!b){
    for(const id of ["before-score","after-score","occurrences","masked-count","links-count"])$(id).textContent="—";
    $("before-meter").value=0;$("after-meter").value=0;setPill($("verdict"),"neutral","Awaiting review");$("graph-count").textContent="0 links";
    $("graph-empty").hidden=false;$("exposure-map").replaceChildren();$("findings").replaceChildren(element("div","empty","No reviewed evidence yet."));
    $("preview-doc").replaceChildren();$("preview").textContent="Run an exposure review to generate the sanitized output.";$("reviewed").disabled=true;$("reviewed").checked=false;
    setPill($("review-progress"),"neutral","0 / 0 reviewed");$("copy").disabled=true;$("download").disabled=true;$("receipt").disabled=true;
    $("export-status").textContent="Review every document before copying or exporting sanitized content.";$("limitations").replaceChildren(element("li",null,"Pattern matching cannot establish de-identification or legal compliance. Always inspect the originals and proposed output."));
    return;
  }
  const a=b.assessment;
  $("before-score").textContent=a.before_index;$("after-score").textContent=a.after_index;$("before-meter").value=a.before_index;$("after-meter").value=a.after_index;
  $("occurrences").textContent=a.total_occurrences;$("masked-count").textContent=a.masked_occurrences;$("links-count").textContent=a.linked_aliases;
  setPill($("verdict"),a.verdict==="hold"?"high":a.verdict==="review"?"medium":"good",a.verdict==="hold"?"Hold sharing":a.verdict==="review"?"Human review needed":"Known patterns addressed");
  renderMap();renderFindings();renderPreview();$("receipt").disabled=false;
  $("limitations").replaceChildren(...a.limitations.filter(t=>!t.startsWith("The backend")).map(s=>element("li",null,s)));
}
function renderMap(){
  const box=$("exposure-map"),signals=state.bundle.metadata.signals.filter(s=>s.document_ids.length>1);
  box.replaceChildren();$("graph-count").textContent=signals.length+" linked value"+(signals.length===1?"":"s");
  $("graph-empty").hidden=signals.length>0;
  if(!signals.length)$("graph-empty").textContent="No exact normalized values repeat between documents. Contextual combinations still require review.";
  for(const s of signals.slice(0,20)){
    const row=element("div","map-row"),left=element("div"),docs=element("div","map-docs");
    left.append(element("strong",null,s.alias),element("small",null,s.disposition==="masked"&&state.bundle.metadata.link_mode==="isolated"?"Isolated in output":"Linkable in output"));
    for(const d of s.document_ids)docs.append(element("span","doc-badge",d));
    row.append(left,element("div","connector"),docs);box.append(row);
  }
  if(signals.length>20)box.append(element("div","hint","Showing the first 20 links. "));
}
function renderFindings(){
  if(!state.bundle)return;
  const filter=$("filter").value,box=$("findings");box.replaceChildren();
  const findings=state.bundle.assessment.findings.filter(f=>filter==="all"||f.severity===filter);
  for(const f of findings){
    const row=element("article","finding"),head=element("div","finding-top"),pill=element("span","pill "+f.severity,f.severity==="info"?"Info":f.severity==="medium"?"Review":f.severity[0].toUpperCase()+f.severity.slice(1));
    head.append(element("strong",null,f.title),pill);row.append(head,element("p",null,f.explanation));
    const d=element("details"),summary=element("summary",null,"Recommendation and evidence");d.append(summary,element("p",null,f.recommendation));
    d.append(element("p","reference",f.id+" · "+(f.documents.join(", ")||"Bundle")+" · "+(f.aliases.join(", ")||"No associated alias")));row.append(d);box.append(row);
  }
  if(!findings.length)box.append(element("div","empty","No findings in this severity group."));
}
function renderPreview(){
  const b=state.bundle;if(!b)return;
  const select=$("preview-doc");select.replaceChildren();
  b.docs.forEach((d,i)=>{const op=element("option",null,d.id+" · "+d.title);op.value=String(i);select.append(op);});select.value=String(state.preview);
  const d=b.docs[state.preview];$("preview").textContent=d.sanitized;$("reviewed").checked=d.manual_review;$("reviewed").disabled=false;
  const a=b.assessment,all=a.reviewed_documents===b.docs.length,allowed=all&&a.verdict!=="hold";
  setPill($("review-progress"),all?"good":"neutral",a.reviewed_documents+" / "+b.docs.length+" reviewed");
  $("download").disabled=!allowed;$("copy").disabled=!allowed;
  $("export-status").textContent=a.verdict==="hold"?"Hold: address retained risk or linkability before export.":!all?"Confirm a manual review for every document before copying or exporting.":"Local review complete. You remain responsible for inspecting unknown sensitive context before sharing.";
}
function exportFile(name,data,type="text/plain"){
  const blob=new Blob([data],{type});const url=URL.createObjectURL(blob);
  const a=document.createElement("a");a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),5000);
}
$("sample").addEventListener("click",()=>{if(state.documents.some(d=>d.text.trim())&&!state.sample&&!confirm("Replace the current documents with the sample?"))return;resetDocs(SAMPLE,true);});
$("clear").addEventListener("click",()=>{if(state.sample||!state.documents.some(d=>d.text.trim())||confirm("Clear the current review?"))resetDocs([cleanDoc()]);});
$("add-document").addEventListener("click",()=>{if(state.documents.length<limits.docs){state.documents.push(cleanDoc());state.active=state.documents.length-1;invalidate();syncEditor();renderTabs();}});
$("remove-doc").addEventListener("click",()=>{if(state.documents.length>1){state.documents.splice(state.active,1);state.active=Math.min(state.active,state.documents.length-1);invalidate();syncEditor();renderTabs();}});
$("doc-title").addEventListener("input",()=>{doc().title=$("doc-title").value.slice(0,120)||"Untitled document";if(state.bundle){state.bundle.docs[state.active].title=doc().title;renderPreview();}renderTabs();});
$("doc-kind").addEventListener("change",()=>{doc().kind=$("doc-kind").value;invalidate();});
$("source-text").addEventListener("input",()=>{
  state.sample=false;
  doc().text=$("source-text").value;doc().manual=[];invalidate();$("char-count").textContent=doc().text.length.toLocaleString()+" characters";$("manual-count").textContent="No manual annotations";
  if(doc().text.length>limits.docChars)notice("Document is over the 60,000-character limit. Shorten or split it before review.","error");
});
for(const id of ["purpose","recipient","link-mode"])$(id).addEventListener("change",()=>{refreshRetention();invalidate();});
for(const [c,v] of Object.entries(categories)){const op=element("option",null,v.label);op.value=c;$("annotation-category").append(op);}
$("annotation-category").value="name";
// Preserve selection when clicking the annotation button. Keyboard activation remains available.
$("mark-selection").addEventListener("click",()=>{
  const t=$("source-text"),start=t.selectionStart,end=t.selectionEnd;
  if(end<=start){notice("Select sensitive text in the original editor first.","error");return;}
  if(end-start>24000){notice("Select a smaller span (maximum 24,000 characters).","error");return;}
  doc().manual.push({start,end,category:$("annotation-category").value});invalidate();$("manual-count").textContent=doc().manual.length+" manual annotation(s)";notice("Manual annotation added. Run review to apply it.");
});
$("clear-marks").addEventListener("click",()=>{doc().manual=[];invalidate();$("manual-count").textContent="No manual annotations";});
$("import-button").addEventListener("click",()=>$("file-input").click());
$("file-input").addEventListener("change",async()=>{
  const files=[...$("file-input").files];$("file-input").value="";
  if((state.documents.length===1&&!doc().text?0:state.documents.length)+files.length>limits.docs){notice("Import fewer files; the bundle limit is 12.","error");return;}
  try{
    const imported=[];
    for(const file of files){
      if(!/\.(?:txt|md|log|csv|json|cpp|c|h|py|js|ts|sql|xml|yaml|yml|java|cs|go|rs)$/i.test(file.name)||file.size>limits.docChars*4)throw new Error("Unsupported or oversized text file.");
      const bytes=await file.arrayBuffer();
      let text;try{text=new TextDecoder("utf-8",{fatal:true}).decode(bytes);}catch{throw new Error("Import requires valid UTF-8 text.");}
      if(text.includes("\u0000")||text.length>limits.docChars)throw new Error("Binary or oversized content cannot be imported.");
      const extension=file.name.split(".").at(-1).toLowerCase(),kind=extension==="log"?"log":["json","csv","xml","yaml","yml"].includes(extension)?"data":["txt","md"].includes(extension)?"text":"code";
      imported.push({title:file.name.slice(0,120),kind,text,manual:[],reviewed:false});
    }
    if(state.documents.reduce((n,d)=>n+d.text.length,0)+imported.reduce((n,d)=>n+d.text.length,0)>limits.bundleChars)throw new Error("The bundle exceeds 200,000 characters.");
    if(!imported.length)return;state.sample=false;if(state.documents.length===1&&!doc().text)state.documents=[];state.documents.push(...imported);state.active=state.documents.length-1;invalidate();syncEditor();renderTabs();notice("Imported "+imported.length+" local text file(s).");
  }catch(e){notice(e.message,"error");}
});
$("analyze").addEventListener("click",()=>{state.documents.forEach(d=>{d.reviewed=false;});if(runScan())$("results").scrollIntoView({block:"start"});else $("alert").scrollIntoView();});
$("filter").addEventListener("change",renderFindings);
$("preview-doc").addEventListener("change",()=>{state.preview=Number($("preview-doc").value);renderPreview();});
$("reviewed").addEventListener("change",()=>{if(!state.bundle)return;state.documents[state.preview].reviewed=$("reviewed").checked;runScan({quiet:true});});
$("copy").addEventListener("click",async()=>{if($("copy").disabled||!state.bundle)return;try{await navigator.clipboard.writeText(state.bundle.docs[state.preview].sanitized);notice("Sanitized text copied to your clipboard.");}catch{notice("Clipboard access is unavailable. Download the reviewed bundle instead.","error");}});
$("download").addEventListener("click",()=>{if($("download").disabled||!state.bundle)return;exportFile("privscope-sanitized.json",JSON.stringify({schema_version:"1.0.0",documents:state.bundle.docs.map(d=>({id:d.id,kind:d.kind,text:d.sanitized}))},null,2),"application/json");});
$("receipt").addEventListener("click",async()=>{if(!state.bundle)return;try{const r=await receipt(state.bundle);exportFile("privscope-integrity-receipt.json",JSON.stringify(r,null,2),"application/json");notice("Integrity receipt exported. It describes sanitized output hashes, not a privacy guarantee.");}catch(e){notice(e.message,"error");}});

resetDocs([cleanDoc()]);
