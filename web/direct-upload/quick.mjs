import {quickReview,MAX_DRAFT,SAMPLE} from './quick-core.mjs';
import {categories} from './core.mjs';
const $=id=>document.getElementById(id);
let marks=[],result=null,lastSelection=[0,0];
for(const [value,info] of Object.entries(categories)){const o=document.createElement('option');o.value=value;o.textContent=info.label;$('category').append(o)}
$('category').value='name';
function updateCount(){
  const n=$('draft').value.length;$('count').textContent=n.toLocaleString()+' / '+MAX_DRAFT.toLocaleString();
  $('count').classList.toggle('hold',n>MAX_DRAFT);$('manual-count').textContent=marks.length?marks.length+' manual mark(s)':'';
}
function invalidate(){result=null;$('results').hidden=true;$('confirm').checked=false;$('copy').disabled=true;$('copystatus').textContent='';$('error').hidden=true;updateCount()}
function edit(){marks=[];lastSelection=[0,0];invalidate()}
function setDraft(text){$('draft').value=text;edit()}
$('draft').addEventListener('input',edit);
for(const event of ['select','keyup','mouseup','touchend','blur'])$('draft').addEventListener(event,()=>{if($('draft').selectionEnd>$('draft').selectionStart)lastSelection=[$('draft').selectionStart,$('draft').selectionEnd]});
$('audience').addEventListener('change',invalidate);
$('example').addEventListener('click',()=>{setDraft(SAMPLE);$('audience').value='public';$('draft').focus()});
$('clear').addEventListener('click',()=>{setDraft('');$('draft').focus()});
$('clear-marks').addEventListener('click',()=>{marks=[];invalidate()});
function error(message){$('error').textContent=message;$('error').hidden=false}
$('mark').addEventListener('click',()=>{
  const [start,end]=lastSelection;
  if(end<=start||end>$('draft').value.length){error('Select the sensitive text in your draft first.');return}
  marks.push({start,end,category:$('category').value});lastSelection=[0,0];invalidate();
});
$('review').addEventListener('click',()=>{
  invalidate();
  try{
    result=quickReview($('draft').value,$('audience').value,marks);
    const klass=result.score<50?'hold':result.score<80?'revise':'ready';
    $('score').textContent=result.score+'/100';$('score').className='score '+klass;$('verdict').textContent=result.verdict;$('verdict').className='verdict '+klass;
    $('summary').textContent=result.verdict+'. '+result.summary;
    const entries=result.findings.map(f=>{const li=document.createElement('li');li.textContent=f.label+' — '+f.action+(f.count>1?' ('+f.count+' matches)':'');return li});
    for(const f of result.contextual){const li=document.createElement('li');li.textContent='Context: '+f.label+' — '+f.action;entries.push(li)}
    $('findings').replaceChildren(...(entries.length?entries:[Object.assign(document.createElement('li'),{textContent:'No supported patterns detected; inspect the draft manually.'})]));
    $('output').textContent=result.output;$('masked-original').textContent=result.maskedDraft;$('masked-original-details').hidden=result.output===result.maskedDraft;$('masked-original-details').open=false;$('ai-input').textContent=result.maskedDraft;$('local-method').textContent=result.method==='conservative rewrite'?'Local estimate · Conservative offline rewrite. No external AI used. Check the exact masked draft before sharing.':'Local estimate · Rule-based masking. No external AI used. Inspect for missed details.';$('results').hidden=false;
  }catch(err){error(err.message)}
});
$('confirm').addEventListener('change',()=>{$('copy').disabled=!result||!$('confirm').checked});
$('copy').addEventListener('click',async()=>{
 if(!result||!$('confirm').checked)return;
 try{await navigator.clipboard.writeText(result.output);$('copystatus').textContent='Copied.'}
 catch{ $('copystatus').textContent='Clipboard unavailable. Select and copy the proposed text manually.'; }
});
updateCount();

let aiResult=null, aiGeneration=0, aiController=null;
const aiElements=$('ai-option');
function resetAI(){
  if(!aiElements)return;
  aiGeneration++;aiController?.abort();aiController=null;aiResult=null;
  $('ai-option').open=false;$('ai-consent').checked=false;$('ai-submit').disabled=true;
  $('ai-status').textContent='';$('ai-result').hidden=true;$('ai-confirm').checked=false;$('ai-copy').disabled=true;$('ai-copy-status').textContent='';
}
if(aiElements){
  for(const id of ['draft','audience'])$(id).addEventListener(id==='draft'?'input':'change',resetAI);
  for(const id of ['example','clear','clear-marks','mark','review'])$(id).addEventListener('click',resetAI);
  $('ai-consent').addEventListener('change',()=>{$('ai-submit').disabled=!result||!$('ai-consent').checked});
  $('ai-submit').addEventListener('click',async()=>{
   if(!result||!$('ai-consent').checked||aiController)return;
   const current=++aiGeneration, original=$('draft').value, local=result, audience=$('audience').value;
   aiController=new AbortController();const {signal}=aiController;
   const timer=setTimeout(()=>aiController?.abort(),65000);
   aiResult=null;$('ai-result').hidden=true;$('ai-submit').disabled=true;$('ai-confirm').checked=false;$('ai-copy').disabled=true;$('ai-status').textContent='Checking AI availability…';
   try{
     const status=await fetch('/api/ai-status',{signal,cache:'no-store'});
     if(!status.ok||!(await status.json()).available)throw new Error('AI is not configured here. Your local result remains available.');
     if(current!==aiGeneration)return;
     $('ai-status').textContent='Reviewing your masked draft… This can take up to a minute.';
     const resp=await fetch('/api/ai-review',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({maskedText:local.maskedDraft,audience,categories:local.findings.map(f=>f.category),consent:true}),signal});
     const data=await resp.json();
     if(!resp.ok)throw new Error(data.error||'AI is unavailable.');
     if(current!==aiGeneration)return;
     const combined=JSON.stringify(data).normalize('NFKC').toLowerCase();
     const known=(await import('./core.mjs')).detect(original,marks);
     if(data.mode!=='ai'||typeof data.output!=='string'||typeof data.summary!=='string'||!Number.isInteger(data.score)||data.score<0||data.score>100||known.some(s=>s.value.length>=3&&combined.includes(s.value.normalize('NFKC').toLowerCase())))throw Error('The AI response did not pass the local privacy check.');
     aiResult=data;$('ai-score').textContent=data.score+'/100 · AI estimate from masked text and category information';
     $('ai-summary').textContent=data.summary;
     $('ai-findings').replaceChildren(...(data.findings?.length?data.findings.filter(c=>Object.hasOwn(categories,c)).map(c=>Object.assign(document.createElement('li'),{textContent:categories[c].label+' — '+categories[c].recommendation})): [Object.assign(document.createElement('li'),{textContent:'No additional supported categories reported. Review manually.'})]));
     $('ai-output').textContent=data.output;$('ai-result').hidden=false;$('ai-status').textContent='AI response received. Compare it with your original before copying.';
   }catch(e){if(current===aiGeneration)$('ai-status').textContent=(e.name==='AbortError'?'AI review timed out.':e.message)+' Local review remains available.'}
   finally{clearTimeout(timer);if(current===aiGeneration){aiController=null;$('ai-submit').disabled=!result||!$('ai-consent').checked}}
  });
  $('ai-confirm').addEventListener('change',()=>{$('ai-copy').disabled=!aiResult||!$('ai-confirm').checked});
  $('ai-copy').addEventListener('click',async()=>{if(!aiResult||!$('ai-confirm').checked)return;try{await navigator.clipboard.writeText(aiResult.output);$('ai-copy-status').textContent='Copied.'}catch{$('ai-copy-status').textContent='Clipboard unavailable. Select and copy manually.'}});
}

// Opening the secondary controls is optional and does not affect initial layout.
document.querySelector('a[href="#options"]').addEventListener('click',()=>{$('options').open=true});
