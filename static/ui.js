'use strict';
const $=id=>document.getElementById(id);
let ar=true, report=null, view=null, answer=null, source='', config={}, version=0;
const t=(en,arabic)=>ar?arabic:en;
const levels=['critical','high','medium','low','info'];
const labels={critical:'حرجة',high:'عالية',medium:'متوسطة',low:'منخفضة',info:'معلومات'};
const label=k=>ar?labels[k]:k.toUpperCase();
const errors={
  invalid:['Check the report fields, severity and text lengths.','راجع حقول التقرير ودرجات الخطورة وأطوال النصوص.'],
  json:['Invalid JSON.','تنسيق JSON غير صحيح.'],
  file:['Choose a JSON file.','اختر ملف JSON.'],
  duplicate:['Duplicate ID or JSON field.','يوجد معرّف أو حقل مكرر.'],
  conflict:['Conflicting input values.','توجد قيم متعارضة في التقرير.'],
  size:['Request exceeds 1 MiB.','حجم الطلب يتجاوز 1 ميبيبايت.'],
  too_many:['Limit the input to 200 findings.','الحد الأقصى 200 ملاحظة.'],
  nested:['Flatten nested instances before import.','حوّل النتائج المتداخلة إلى قائمة مسطحة أولًا.'],
  busy:['Two requests are in progress. Retry shortly.','هناك طلبان قيد التنفيذ. حاول بعد قليل.'],
  provider:['Gemini rejected the request. Check the model and API settings.','رفض Gemini الطلب. راجع إعدادات الاتصال والنموذج.'],
  empty:['No findings to analyze.','لا توجد ملاحظات للتحليل.'],
  configuration:['Set GEMINI_API_KEY in .env and restart the app.','اضبط GEMINI_API_KEY في ملف ‎.env ثم أعد التشغيل.'],
  credentials:['Check your Gemini key and permissions.','تحقق من مفتاح Gemini والصلاحيات.'],
  model:['Check GEMINI_MODEL in .env.','تحقق من اسم GEMINI_MODEL في ملف الإعدادات.'],
  quota:['Gemini usage limit reached. Retry later.','بلغت حد استخدام Gemini. حاول لاحقًا.'],
  budget:['Use a smaller report or disable excerpts.','قلّل حجم التقرير أو أوقف المقتطفات.'],
  preview:['Preview the current data again.','راجع البيانات الحالية مرة أخرى.'],
  invalid_output:['The model response failed validation and was withheld.','لم يجتز رد النموذج التحقق، لذلك لم يُعرض.'],
  timeout:['Gemini timed out. Local results remain available.','انتهت مهلة Gemini. النتائج المحلية متاحة.'],
  incomplete:['Incomplete response. Try fewer groups.','الرد غير مكتمل. جرّب مجموعات أقل.'],
  network:['Connection failed. Check your network and service.','تعذر الاتصال. تحقق من الشبكة والخدمة.']
};
function elem(tag,text,cls){
  const e=document.createElement(tag);
  if(text!==undefined)e.textContent=text;
  if(cls)e.className=cls;
  return e;
}
function notice(message=''){
  $('notice').textContent=message;
  $('notice').hidden=!message;
}
function fail(error){
  const pair=errors[error.message]||['Could not complete the request.','لم يكتمل الطلب. راجع إعدادات الخدمة.'];
  notice(t(...pair));
  $('notice').scrollIntoView({block:'nearest'});
}
async function call(path,options={}){
  let r;
  try{r=await fetch(path,options)}catch{throw Error('network')}
  const data=await r.json();
  if(!r.ok)throw Error(data.error);
  return data;
}
function paintGroups(){
  const area=$('groups');
  area.replaceChildren();
  const filtered=view.groups.filter(g=>!$('filter').value||g.severity===$('filter').value);
  for(const g of filtered){
    const div=elem('article',undefined,'group');
    const head=elem('div',undefined,'row');
    const title=elem('h3',g.group_id+'  ·  '+g.name);title.dir='auto';
    head.append(title,elem('span',label(g.severity),'tag '+g.severity));
    const missing=g.members.filter(m=>m.missing).length;
    const summary=t(g.count+' findings  ·  '+missing+' without evidence  ·  Deduction '+g.deduction,
        'عدد الملاحظات '+g.count+'  ·  بلا دليل '+missing+'  ·  الخصم '+g.deduction);
    const details=elem('details');
    details.append(elem('summary',t('Review locations','مراجعة المواضع')));
    const list=elem('ul');
    for(const m of g.members){
      const li=elem('li');
      li.append(elem('bdi',m.id+' · '+m.location),document.createTextNode(' — '+(m.missing?t('Needs review','يحتاج مراجعة'):(view.payload.groups.find(x=>x.group_id===g.group_id).members.find(x=>x.finding_id===m.id).evidence_status==='provided'?t('Excerpt in payload','مقتطف ضمن بيانات الطلب'):t('Withheld from Gemini','الدليل محجوب عن Gemini')))));
      list.append(li);
    }
    details.append(list);
    div.append(head,elem('p',summary,'desc'),details);
    const entry=answer?.analysis.groups.find(a=>a.group_id===g.group_id);
    if(entry){
      const part=elem('div',undefined,'answer');
      part.append(elem('b','Gemini · '+t('Summary','الملخص')),elem('p',entry.summary));
      if(entry.potential_impact){
        part.append(elem('b',t('Potential impact','الأثر المحتمل')+' · '+entry.evidence_finding_ids.join(', ')),elem('p',entry.potential_impact));
      }
      part.append(elem('b',t('Recommended action','الإجراء المقترح')),elem('p',entry.recommended_action));
      div.append(part);
    }
    area.append(div);
  }
  if(!filtered.length)area.append(elem('p',t('No matching findings. An empty report is unscored.','لا توجد ملاحظات مطابقة. لا تُمنح درجة لتقرير فارغ.')));
}
function paint(){
  $('connection').textContent=config.configured?t('●  Key configured','●  المفتاح مضبوط'):t('●  Local mode','●  الوضع المحلي');
  if(!view)return;
  $('result').hidden=false;
  $('source').textContent=source==='sample'?t('Synthetic sample','تقرير اصطناعي'):t('Imported report','تقرير مستورد');
  const stats=[
    [t('Local score','الدرجة المحلية'),view.score===null?'—':view.score+' / 100 · '+view.grade],
    [t('Findings','الملاحظات'),view.findings],
    [t('Groups','المجموعات'),view.groups.length],
    [t('Without evidence','بلا دليل'),view.missing]];
  $('stats').replaceChildren(...stats.map(([name,v])=>{
    const card=elem('div',undefined,'card metric');card.append(elem('small',name),elem('strong',v));return card;
  }));
  $('overview').textContent=view.groups.length?t('Executive summary · Highest reported severity '+label(view.groups[0].severity)+' · '+view.missing+' findings without source evidence','الملخص التنفيذي · أعلى خطورة مُبلّغ عنها '+label(view.groups[0].severity)+' · عدد الملاحظات بلا دليل في المصدر '+view.missing):t('Empty report','تقرير فارغ');
  const current=$('filter').value;
  $('filter').replaceChildren(new Option(t('All severities','كل الدرجات'),''),...levels.map(k=>new Option(label(k),k)));
  $('filter').value=current;
  $('severity').replaceChildren(...levels.map(k=>{
    const n=view.groups.filter(g=>g.severity===k).length;
    const line=elem('div',undefined,'breakdown'), bar=elem('progress');
    bar.max=view.groups.length||1;bar.value=n;
    line.append(elem('span',label(k)),bar,elem('b',n));return line;
  }));
  $('status').textContent=answer?t('Validated response · ','رد اجتاز التحقق · ')+answer.model:
    t('Data stays local until you choose to send it. Gemini writes in Arabic.','تبقى البيانات محليًا حتى تختار إرسالها. يكتب Gemini بالعربية.');
  $('inspect').disabled=!view.groups.length;
  paintGroups();
}
function reset(){
  version++;view=null;answer=null;report=null;notice();$('result').hidden=true;$('filter').value='';
}
async function load(text,origin){
  reset();
  const stamp=version;
  $('input').value=text;
  try{
    const response=await call('/preview?excerpts='+Number($('excerpts').checked),
      {method:'POST',headers:{'Content-Type':'application/json'},body:text});
    if(stamp!==version)return;
    source=origin;report=text;view=response;paint();
  }catch(e){if(stamp===version)fail(e)}
}
function newInput(){
  $('excerpts').checked=false;
  reset();
}
$('input').oninput=newInput;
$('parse').onclick=()=>load($('input').value,'manual');
$('excerpts').onchange=()=>{if(report)load(report,source)};
$('sample').onclick=async()=>{
  newInput();const stamp=version;
  try{
    const sample=await call('/sample');
    if(stamp===version)await load(JSON.stringify(sample,null,2),'sample');
  }catch(e){if(stamp===version)fail(e)}
};
$('upload').onclick=()=>$('file').click();
$('file').onchange=async()=>{
  const file=$('file').files[0];if(!file)return;
  $('file').value='';newInput();const stamp=version;
  if(file.size>1048576)return fail(Error('size'));
  try{
    const text=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
    if(stamp===version)await load(text,'file');
  }catch{fail(Error('json'))}
};
$('inspect').onclick=()=>{
  $('payload').textContent=JSON.stringify(view.payload,null,2);
  const problem=!view.fits?'budget':!config.configured?'configuration':null;
  $('reason').textContent=problem?t(...errors[problem]):config.model;
  $('send').disabled=!!problem;$('dialog').showModal();
};
$('close').onclick=()=>$('dialog').close();
$('send').onclick=async()=>{
  $('dialog').close();const stamp=version;
  $('inspect').disabled=true;answer=null;paintGroups();
  notice(t('Waiting for Gemini…','جارٍ انتظار رد Gemini…'));
  try{
    const result=await call('/analyze?excerpts='+Number($('excerpts').checked),{
      method:'POST',headers:{'Content-Type':'application/json','X-Report-Preview':view.preview_id},body:report});
    if(stamp!==version)return;
    if(result.preview_id!==view.preview_id)throw Error('preview');
    answer=result;notice();paint();
  }catch(e){if(stamp===version)fail(e)}
  finally{if(stamp===version)$('inspect').disabled=false}
};
$('filter').onchange=paintGroups;
let printFilter;
window.addEventListener('beforeprint',()=>{
  if(!view)return;
  printFilter=$('filter').value;
  if(printFilter){$('filter').value='';paintGroups()}
});
window.addEventListener('afterprint',()=>{
  if(view&&printFilter){$('filter').value=printFilter;paintGroups()}
  printFilter='';
});
$('print').onclick=()=>window.print();
$('export').onclick=()=>{
  const {payload,preview_id,fits,...summary}=view;
  const a=elem('a');a.download='report-summary.json';
  a.href=URL.createObjectURL(new Blob([JSON.stringify({...summary,gemini:answer},null,2)],{type:'application/json'}));
  a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
};
const pairs=[...document.querySelectorAll('[data-en]')].map(e=>[e,e.textContent]);
$('lang').onclick=()=>{
  ar=!ar;document.documentElement.lang=ar?'ar':'en';document.documentElement.dir=ar?'rtl':'ltr';
  $('lang').textContent=ar?'English':'العربية';
  pairs.forEach(([node,arabic])=>node.textContent=t(node.dataset.en,arabic));paint();
};
call('/health').then(data=>{config=data;paint()}).catch(fail);
$('sample').click();
