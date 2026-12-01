import {Vault, STORAGE_KEY, LEGACY_KEY, MAX_BYTES, FORMAT, validateDB, parseJSON, openBackup, encryptDB} from './vault.js';
import {createViews} from './views.js';

const $=id=>document.getElementById(id);
const state={db:Object.create(null),mode:'month'};
const views=createViews(state,$,queueSave);
let vault, opened=false, busy=false, generation=0, tail=Promise.resolve(), lastActivity=Date.now(), failures=0;
let dialogCancel=null, locking=null, recovery=null;
let operation=Promise.resolve();
let pendingFile=null;
const IDLE_MS=5*60*1000;
function status(message,error=false) { $('status').textContent=message; $('status').classList.toggle('error',error); }
function download(raw) {
  const url=URL.createObjectURL(new Blob([raw],{type:'application/json'}));
  const a=document.createElement('a'); a.href=url; a.download='日子有序加密備份-'+new Date().toISOString().slice(0,10)+'.json';
  a.click(); setTimeout(()=>URL.revokeObjectURL(url),60000);
}
function gate(message='') {
  $('app').hidden=true; $('gate').hidden=false; $('main').replaceChildren();
  $('password').value=''; $('password-confirm').value=''; $('migration-consent').checked=false;
  $('notice').textContent=message;
  const exists=localStorage.getItem(STORAGE_KEY)!==null;
  const legacy=localStorage.getItem(LEGACY_KEY)!==null;
  $('gate-title').textContent=exists?'解鎖我的財務紀錄':'設定資料保護密碼';
  $('unlock').textContent=exists?'解鎖':'設定密碼並加密';
  $('password').autocomplete=exists?'current-password':'new-password';
  $('password').minLength=exists?1:12;
  $('confirm-label').hidden=exists; $('password-confirm').required=!exists;
  $('migration-label').hidden=!(legacy&&!exists);
  $('migration-consent').required=legacy&&!exists;
  $('password-help').textContent=exists?'輸入本機密碼。密碼無法找回；不要清除網站資料。':'請設定至少 12 個字元的獨有長密碼。請妥善記住，遺失後無法代為找回紀錄。';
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
  status('資料已加密。切到背景或閒置 5 分鐘會鎖定。'); views.render();
  if(pendingFile)status('已選取備份檔，請按「還原」繼續。');
}
function queueSave() {
  if (!opened || busy) return;
  const snapshot=validateDB(state.db), session=generation;
  status('正在加密儲存…');
  tail=tail.catch(()=>{}).then(async()=>{
    await vault.save(snapshot);
    if(opened&&generation===session) status('已加密並自動儲存');
  });
  tail.catch(()=>{if(opened&&generation===session) status('儲存失敗，請立即備份。可能是空間不足或另一分頁已更新。',true);});
}
async function lock(reason='已鎖定，請輸入密碼。') {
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
    gate(reason); $('curtain').hidden=true;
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
    label.append(input); $('modal-fields').append(label);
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
  const confirmation=$('password-confirm').value;
  $('password').value=''; $('password-confirm').value='';
  try {
    if(failures) await new Promise(resolve=>setTimeout(resolve,Math.min(1000*2**Math.min(failures,4),16000)));
    if(session!==generation||document.hidden) return;
    vault=new Vault(localStorage);
    let db;
    if(vault.raw!==null) {
      try {db=await vault.unlock(password);} catch {failures++; throw Error('密碼不正確或加密資料已損壞，原有資料未變更。');}
    } else {
      if(password!==confirmation) throw Error('兩次密碼不相同，請重新輸入。');
      const old=localStorage.getItem(LEGACY_KEY);
      db=old===null?Object.create(null):validateDB(parseJSON(old));
      if(old!==null&&!$('migration-consent').checked) throw Error('請同意將舊資料轉成加密紀錄。');
      if(session!==generation||document.hidden) return;
      await vault.create(password,db);
      // Remove only this app's exact legacy value, and only after successful verified encryption.
      if(old!==null&&localStorage.getItem(LEGACY_KEY)===old) localStorage.removeItem(LEGACY_KEY);
    }
    if(session!==generation||document.hidden) {vault.lock();return;}
    failures=0; reveal(db);
    if(localStorage.getItem(LEGACY_KEY)!==null) status('仍有舊版未加密資料，請備份後聯絡維護者確認，不會自動覆寫。',true);
  } catch(error) { if(session===generation) $('notice').textContent=error.message||'無法開啟安全儲存，原有資料未變更。'; }
  finally {password='';busy=false;$('unlock').disabled=false;}
};
$('monthly').onclick=()=>{if(opened&&!busy){state.mode='month';views.render();}};
$('annual').onclick=()=>{if(opened&&!busy){state.mode='annual';views.render();}};
$('year').onchange=$('month').onchange=()=>{if(opened&&!busy)views.render();};
$('lock').onclick=()=>lock();
$('backup').onclick=()=>action(async session=>{
  // Encrypt the latest in-memory state even if browser storage is full.
  const raw=JSON.stringify(await encryptDB(state.db,vault.key,vault.salt));
  if(active(session)) {download(raw);status('已匯出加密備份。還原時需要這份備份建立當時的密碼。');}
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
  if(!await ask('確認取代目前紀錄',`這份備份包含 ${Object.keys(data).length} 個月份。還原會取代目前所有紀錄，建議先取消並備份。舊版明文備份會在匯入後加密儲存，原檔仍需自行妥善保管。`,[],'確認還原'))return;
  if(!active(session))return;
  await vault.save(data); // Persist before replacing the visible/in-memory records.
  if(active(session)){reveal(data);status('還原完成，已使用目前的解鎖密碼加密儲存。');}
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
  if(event.key===STORAGE_KEY||event.key===LEGACY_KEY||event.key===null) lock('網站資料已在其他分頁變更，請重新解鎖確認。');
});
window.addEventListener('beforeunload',event=>{if(opened&&$('status').textContent==='正在加密儲存…'){event.preventDefault();event.returnValue='';}});
try {
  if(window.top!==window.self)throw Error('為保護資料，請直接開啟「日子有序」網站。');
  if(!isSecureContext||!crypto.subtle)throw Error('此瀏覽器不支援安全加密。請使用新版 Safari 或 Chrome，並以 HTTPS 開啟。');
  vault=new Vault(localStorage); gate();
} catch(error) {$('notice').textContent=error.message;$('unlock-form').hidden=true;}
if('serviceWorker' in navigator&&isSecureContext) {
  navigator.serviceWorker.register('./sw.js',{updateViaCache:'none'}).then(reg=>{
    reg.update();
    const notify=()=>{if(reg.waiting&&opened)status('有安全更新，請先備份並關閉所有「日子有序」分頁後重新開啟。');};
    notify(); reg.addEventListener('updatefound',()=>reg.installing?.addEventListener('statechange',notify));
  }).catch(()=>{if(opened)status('離線快取無法更新；線上加密功能仍可使用。');});
}
