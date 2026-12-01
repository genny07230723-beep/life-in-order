import {Vault, STORAGE_KEY, LEGACY_KEY, MAX_BYTES, FORMAT, validateDB, parseJSON, openBackup, encryptDB, sealBackup} from './vault.js?v=3.1';
import {createViews} from './views.js?v=3.1';

const $=id=>document.getElementById(id);
const state={db:Object.create(null),mode:'month'};
const views=createViews(state,$,queueSave);
let vault, opened=false, busy=false, generation=0, tail=Promise.resolve(), lastActivity=Date.now(), failures=0;
let dialogCancel=null, locking=null, recovery=null;
let operation=Promise.resolve();
let pendingFile=null;
const IDLE_MS=5*60*1000;
function status(message,error=false) { $('status').textContent=message; $('status').classList.toggle('error',error); }
function download(raw,encrypted=true) {
  const url=URL.createObjectURL(new Blob([raw],{type:'application/json'}));
  const a=document.createElement('a'); a.href=url; a.download=(encrypted?'日子有序加密備份-':'日子有序備份-')+new Date().toISOString().slice(0,10)+'.json';
  a.click(); setTimeout(()=>URL.revokeObjectURL(url),60000);
}
function gate(message='') {
  $('app').hidden=true; $('gate').hidden=false; $('main').replaceChildren();
  $('password').value=''; $('password-confirm').value=''; $('migration-consent').checked=false;
  $('notice').textContent=message;
  $('gate-title').textContent='解鎖既有的財務紀錄';
  $('unlock').textContent='解鎖';
  $('password').autocomplete='current-password'; $('password').minLength=1;
  $('confirm-label').hidden=true; $('password-confirm').required=false;
  $('migration-label').hidden=true; $('migration-consent').required=false;
  $('password-help').textContent='這台裝置先前已啟用密碼保護。請先用原密碼解鎖，再按「關閉密碼保護」，之後即可直接開啟。原有資料不會被清除。';
  $('unlock-form').hidden=false; $('unlock').disabled=false;
}
function reveal(db) {
  state.db=validateDB(db); opened=true; busy=false; generation++; lastActivity=Date.now();
  // Include the years of restored records without silently dropping them from the selector.
  const years=new Set(Array.from({length:41},(_,i)=>2020+i));
  years.add(new Date().getFullYear()); Object.keys(state.db).forEach(k=>years.add(Number(k.split('-')[0])));
  const selected=$('year').value;
  $('year').replaceChildren(...[...years].sort((a,b)=>a-b).map(y=>new Option(y,y)));
  $('year').value=selected||new Date().getFullYear();
  $('gate').hidden=true; $('app').hidden=false; $('password').value=''; $('password-confirm').value='';
  $('lock').hidden=$('change-password').hidden=!vault.protected;
  $('protection').textContent=vault.protected?'關閉密碼保護':'啟用密碼保護';
  status(vault.protected?'密碼保護已開啟，切到背景或閒置 5 分鐘會鎖定。':'已直接開啟，自動儲存於此瀏覽器。'); views.render();
  if(pendingFile)status('已選取備份檔，請按「還原」繼續。');
}
function queueSave() {
  if (!opened || busy) return;
  const snapshot=validateDB(state.db), session=generation;
  status('正在儲存…');
  tail=tail.catch(()=>{}).then(async()=>{
    await vault.save(snapshot);
    if(opened&&generation===session) status(vault.protected?'已加密並自動儲存':'已自動儲存');
  });
  tail.catch(()=>{if(opened&&generation===session) status('儲存失敗，請立即備份。可能是空間不足或另一分頁已更新。',true);});
}
async function lock(reason='已鎖定，請輸入密碼。') {
  if(!vault?.protected)return;
  if(locking) return locking;
  if(!opened) { if(busy) generation++; return; }
  // Mask synchronously, before awaiting encryption or IndexedDB/browser work.
  $('curtain').hidden=false; $('app').hidden=true; $('main').replaceChildren();
  opened=false; generation++; if(dialogCancel) dialogCancel();
  locking=(async()=>{
    try { await tail; } catch { reason='最近的變更尚未儲存成功。請先下載救援備份，再重新解鎖確認紀錄。'; }
    await operation.catch(()=>{});
    if(vault.pending) recovery=vault.pending;
    state.db=Object.create(null); vault.lock(); busy=false;
    vault=new Vault(localStorage);
    if(vault.protected)gate(reason);else reveal(vault.loadPlain());
    $('curtain').hidden=true;
    if(recovery&&!$('recovery')) {
      const button=document.createElement('button'); button.id='recovery'; button.textContent='下載未儲存變更的加密救援備份';
      button.onclick=()=>download(recovery); $('gate').append(button);
    }
  })().finally(()=>{locking=null;});
  return locking;
}
function ask(title,help,fields=[],submit='確認') {
  if(!opened) return Promise.resolve(null);
  $('modal-title').textContent=title; $('modal-help').textContent=help; $('modal-error').textContent='';
  $('modal-fields').replaceChildren(); $('modal-submit').textContent=submit;
  for(const field of fields) {
    const label=document.createElement('label'); label.textContent=field.label;
    const input=document.createElement('input'); input.name=field.name; input.type='password'; input.required=true;
    input.maxLength=256; input.minLength=field.new?12:1; input.autocomplete=field.new?'new-password':'current-password';
    if(field.type==='select') {
      const select=document.createElement('select');select.name=field.name;
      for(const [value,text] of field.options)select.add(new Option(text,value));
      select.value=field.options[0][0];label.append(select);
      select.onchange=()=>{for(const item of $('modal-fields').children){if(item.dataset?.when){const visible=select.value===item.dataset.when;item.hidden=!visible;const passwordInput=item.querySelector('input');passwordInput.required=visible;passwordInput.minLength=visible?12:0;}}};
    } else {
      if(field.when){label.dataset.when=field.when;label.hidden=true;input.required=false;input.minLength=0;}
      label.append(input);
    }
    $('modal-fields').append(label);
  }
  $('modal').showModal();
  return new Promise(resolve=>{
    const done=value=>{ $('modal').close(); $('modal-fields').replaceChildren(); $('modal-form').onsubmit=null; dialogCancel=null; resolve(value); };
    $('modal-form').onsubmit=event=>{event.preventDefault(); done(Object.fromEntries(new FormData($('modal-form'))));};
    $('modal-cancel').onclick=()=>done(null);
    $('modal').oncancel=event=>{event.preventDefault();done(null);};
    dialogCancel=()=>done(null);
  });
}
async function action(fn) {
  if(!opened||busy) return;
  busy=true; const session=generation;
  $('main').inert=true; $('year').disabled=$('month').disabled=true;
  operation=(async()=>{await tail.catch(()=>{});await fn(session);})();
  try { await operation; }
  catch(error) {if(opened&&session===generation) status(error.message||'操作失敗，原有資料保留。',true);}
  finally {if(session===generation) busy=false; $('main').inert=false;$('year').disabled=$('month').disabled=false;}
}
function active(session) {return opened&&generation===session;}
$('unlock-form').onsubmit=async event=>{
  event.preventDefault(); if(busy||document.hidden) return;
  busy=true; $('unlock').disabled=true; const session=++generation;
  let password=$('password').value;
  $('password').value=''; $('password-confirm').value='';
  try {
    if(failures) await new Promise(resolve=>setTimeout(resolve,Math.min(1000*2**Math.min(failures,4),16000)));
    if(session!==generation||document.hidden) return;
    vault=new Vault(localStorage);
    let db;
    if(vault.protected) {
      try {db=await vault.unlock(password);} catch {failures++; throw Error('密碼不正確或加密資料已損壞，原有資料未變更。');}
    } else {
      db=vault.loadPlain();
    }
    if(session!==generation||document.hidden) {vault.lock();return;}
    failures=0; reveal(db);
  } catch(error) { if(session===generation) $('notice').textContent=error.message||'無法開啟安全儲存，原有資料未變更。'; }
  finally {password='';busy=false;$('unlock').disabled=false;}
};
$('monthly').onclick=()=>{if(opened&&!busy){state.mode='month';views.render();}};
$('annual').onclick=()=>{if(opened&&!busy){state.mode='annual';views.render();}};
$('year').onchange=$('month').onchange=()=>{if(opened&&!busy)views.render();};
$('lock').onclick=()=>lock();
$('protection').onclick=()=>action(async session=>{
  if(vault.protected){
    const answer=await ask('關閉密碼保護','確認後會保留全部紀錄，改為不加密儲存在此瀏覽器，之後直接開啟。能使用這台裝置的人可能看到資料。',[{name:'current',label:'原密碼'}],'保留紀錄並關閉保護');
    if(!answer||!active(session))return;
    try{await vault.disablePassword(answer.current,state.db);}finally{answer.current='';}
  }else{
    if(!isSecureContext||!crypto.subtle)throw Error('此瀏覽器不支援安全加密，仍可直接使用帳本。');
    const answer=await ask('啟用密碼保護','現有紀錄會加密保留。之後開啟需要密碼，遺失密碼無法代為找回。',[{name:'next',label:'密碼（至少 12 個字元）',new:true},{name:'confirm',label:'再次輸入密碼',new:true}],'啟用保護');
    if(!answer||!active(session))return;
    try{if(answer.next!==answer.confirm)throw Error('兩次密碼不相同，未變更資料。');await vault.create(answer.next,state.db);}finally{answer.next=answer.confirm='';}
  }
  if(active(session)){reveal(state.db);if(document.hidden&&vault.protected)lock();}
});
$('backup').onclick=()=>action(async session=>{
  const answer=await ask('備份紀錄','一般備份可直接還原；加密備份需自行設定密碼，還原時使用這份備份的密碼。',[
    {type:'select',name:'kind',label:'備份方式',options:[['plain','一般備份（不加密）'],['encrypted','加密備份']]},
    {name:'password',label:'備份密碼（至少 12 個字元）',new:true,when:'encrypted'},
    {name:'confirm',label:'再次輸入備份密碼',new:true,when:'encrypted'}],'下載備份');
  if(!answer||!active(session))return;
  try{
    const encrypted=answer.kind==='encrypted';
    if(encrypted&&answer.password!==answer.confirm)throw Error('兩次備份密碼不相同，請重新備份。');
    const raw=JSON.stringify(encrypted?await sealBackup(state.db,answer.password):validateDB(state.db));
    if(active(session)){download(raw,encrypted);status(encrypted?'已匯出加密備份，請記住這份備份的密碼。':'已匯出一般備份，請妥善保存，避免傳給他人。');}
  }finally{answer.password=answer.confirm='';}
});
$('restore').onclick=()=>{if(opened&&!busy){if(pendingFile)restoreFile();else $('file').click();}};
$('file').onchange=()=>{
  pendingFile=$('file').files[0]||null; $('file').value='';
  if(opened)restoreFile();
  else if(pendingFile)$('notice').textContent='備份檔已選取，請解鎖後再按「還原」繼續。';
};
function restoreFile() {return action(async session=>{
  const file=pendingFile; pendingFile=null; if(!file)return;
  if(file.size>MAX_BYTES) throw Error('備份檔超過 2 MB，已拒絕讀取。');
  const source=parseJSON(await file.text()); if(!active(session))return;
  let data;
  if(source&&source.format===FORMAT) {
    const answer=await ask('解密備份','請輸入這份備份建立當時的密碼。',[{name:'password',label:'備份密碼'}]);
    if(!answer||!active(session))return;
    try {data=await openBackup(source,answer.password);} catch {throw Error('備份密碼不正確或檔案損壞，原有資料未變更。');}
    finally {answer.password='';}
  } else {data=validateDB(source);}
  if(!active(session))return;
  if(!await ask('確認取代目前紀錄',`這份備份包含 ${Object.keys(data).length} 個月份。還原會取代目前所有紀錄，建議先取消並備份。匯入後會沿用目前的密碼保護設定。`,[],'確認還原'))return;
  if(!active(session))return;
  await vault.save(data); // Persist before replacing the visible/in-memory records.
  if(active(session)){reveal(data);status(vault.protected?'還原完成，已使用目前的解鎖密碼加密儲存。':'還原完成，已自動儲存。');}
});}
$('change-password').onclick=()=>action(async session=>{
  const answer=await ask('更改資料保護密碼','舊備份仍需要原密碼。更改後請重新備份。',[
    {name:'current',label:'目前密碼'},{name:'next',label:'新密碼（至少 12 個字元）',new:true},{name:'confirm',label:'再次輸入新密碼',new:true}]);
  if(!answer||!active(session))return;
  try {
    if(answer.next!==answer.confirm)throw Error('兩次新密碼不相同，未變更密碼。');
    await vault.changePassword(answer.current,answer.next,state.db);
    if(active(session))status('密碼已更新，請立即建立新的加密備份。');
  } finally {answer.current=answer.next=answer.confirm='';}
});
for(let m=1;m<=12;m++)$('month').add(new Option(m+'月',m));
$('month').value=new Date().getMonth()+1;
for(const event of ['pointerdown','keydown','input']) document.addEventListener(event,()=>{lastActivity=Date.now();},{passive:true});
setInterval(()=>{if(opened&&Date.now()-lastActivity>=IDLE_MS)lock('閒置已超過 5 分鐘，已自動鎖定。');},1000);
document.addEventListener('visibilitychange',()=>{if(document.hidden)lock('切換到背景，已自動鎖定。');});
window.addEventListener('pagehide',()=>lock());
window.addEventListener('storage',event=>{
  if(event.key===STORAGE_KEY||event.key===LEGACY_KEY||event.key===null) {
    if(vault?.protected)lock('網站資料已在其他分頁變更，請重新解鎖確認。');
    else if(opened){opened=false;generation++;if(dialogCancel)dialogCancel();$('app').hidden=true;$('main').replaceChildren();
      Promise.allSettled([tail,operation]).then(()=>{try{vault=new Vault(localStorage);if(vault.protected){state.db=Object.create(null);gate('另一分頁已啟用密碼保護，請解鎖。');}else reveal(vault.loadPlain());}catch(error){gate(error.message);$('unlock-form').hidden=true;}});
    }
  }
});
window.addEventListener('beforeunload',event=>{if(opened&&$('status').textContent==='正在儲存…'){event.preventDefault();event.returnValue='';}});
try {
  if(window.top!==window.self)throw Error('為保護資料，請直接開啟「日子有序」網站。');
  vault=new Vault(localStorage);
  if(vault.protected)gate();else reveal(vault.loadPlain());
} catch(error) {$('notice').textContent=error.message;$('unlock-form').hidden=true;}
if('serviceWorker' in navigator&&isSecureContext) {
  navigator.serviceWorker.register('./sw.js',{updateViaCache:'none'}).then(reg=>{
    reg.update();
    const notify=()=>{if(reg.waiting&&opened)status('有安全更新，請先備份並關閉所有「日子有序」分頁後重新開啟。');};
    notify(); reg.addEventListener('updatefound',()=>reg.installing?.addEventListener('statechange',notify));
  }).catch(()=>{if(opened)status('離線快取無法更新；線上加密功能仍可使用。');});
}
