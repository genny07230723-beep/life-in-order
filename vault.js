// Plain local mode is the default; password encryption is an explicit choice.
export const FORMAT = 'life-in-order-encrypted';
export const PLAIN_FORMAT = 'life-in-order-local';
export const ITERATIONS = 600000;
export const MAX_BYTES = 2 * 1024 * 1024;
export const LEGACY_KEY = 'life-in-order-v1';
export const STORAGE_KEY = 'life-in-order-vault-v1';
const encoder = new TextEncoder();
const aad = encoder.encode(`${FORMAT}:1`);
const fail = message => { throw new Error(message); };
export function validateDB(value) {
  if (!value || Array.isArray(value) || typeof value !== 'object') fail('資料格式不正確');
  const entries = Object.entries(value);
  if (entries.length > 1200) fail('最多支援 1200 個月份');
  const clean = Object.create(null);
  for (const [month, row] of entries) {
    if (!/^(?:19|20|21)\d{2}-(?:[1-9]|1[0-2])$/.test(month) || !Array.isArray(row) || row.length !== 8 ||
        !row.every(v => v === '' || (typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1e12))) fail('月份或金額格式不正確');
    clean[month] = [...row];
  }
  return clean;
}
export function parseJSON(text) {
  if (typeof text !== 'string' || encoder.encode(text).length > MAX_BYTES) fail('檔案過大或格式不正確');
  return JSON.parse(text);
}
function b64(bytes) { return btoa(Array.from(bytes, b => String.fromCharCode(b)).join('')); }
function bytes(text, length) {
  if (typeof text !== 'string' || text.length > MAX_BYTES || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) fail('加密檔案格式不正確');
  const result = Uint8Array.from(atob(text), c => c.charCodeAt(0));
  if (b64(result) !== text || (length && result.length !== length)) fail('加密檔案格式不正確');
  return result;
}
export function validateEnvelope(value) {
  if (!value || value.format !== FORMAT || value.version !== 1 || value.kdf !== 'PBKDF2-SHA256' ||
      value.iterations !== ITERATIONS || value.cipher !== 'AES-GCM') fail('不支援的加密備份格式');
  bytes(value.salt, 16); bytes(value.iv, 12);
  if (bytes(value.data).length < 16) fail('加密資料不完整');
  return value;
}
export function validatePassword(password) {
  if (typeof password !== 'string' || [...password].length < 12 || password.length > 256) fail('請設定至少 12 個字元、最多 256 個字元的密碼');
}
export async function deriveKey(password, salt) {
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2', hash:'SHA-256', iterations:ITERATIONS, salt:bytes(salt,16)},
    material, {name:'AES-GCM', length:256}, false, ['encrypt','decrypt']);
}
export async function encryptDB(db, key, salt) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({name:'AES-GCM', iv, additionalData:aad}, key, encoder.encode(JSON.stringify(validateDB(db))));
  return {format:FORMAT, version:1, kdf:'PBKDF2-SHA256', iterations:ITERATIONS, cipher:'AES-GCM', salt, iv:b64(iv), data:b64(new Uint8Array(data))};
}
export async function decryptDB(envelope, key) {
  validateEnvelope(envelope);
  const plain = await crypto.subtle.decrypt({name:'AES-GCM', iv:bytes(envelope.iv,12), additionalData:aad}, key, bytes(envelope.data));
  return validateDB(parseJSON(new TextDecoder('utf-8',{fatal:true}).decode(plain)));
}
export async function openBackup(envelope, password) {
  validateEnvelope(envelope);
  return decryptDB(envelope, await deriveKey(password, envelope.salt));
}
export async function sealBackup(data,password) {
  validatePassword(password);
  const salt=b64(crypto.getRandomValues(new Uint8Array(16)));
  return encryptDB(data,await deriveKey(password,salt),salt);
}
export class Vault {
  constructor(storage) { this.storage=storage; this.raw=storage.getItem(STORAGE_KEY); this.legacyRaw=storage.getItem(LEGACY_KEY); this.key=null; this.salt=null; }
  get protected() { return this.raw!==null && parseJSON(this.raw).format===FORMAT; }
  loadPlain() {
    if(this.raw===null) return this.legacyRaw===null?Object.create(null):validateDB(parseJSON(this.legacyRaw));
    const record=parseJSON(this.raw);
    if(record.format!==PLAIN_FORMAT||record.version!==1) fail('資料需要解鎖或格式不正確，原有紀錄未變更');
    return validateDB(record.data);
  }
  async create(password, data) {
    if (this.raw !== null) this.loadPlain(); // Refuse to replace an existing encrypted/corrupt record.
    validatePassword(password);
    const salt=b64(crypto.getRandomValues(new Uint8Array(16)));
    const key=await deriveKey(password,salt);
    const envelope=await encryptDB(data,key,salt);
    await decryptDB(envelope,key); // Verify the encrypted migration before any plaintext can be removed.
    await this.commit(JSON.stringify(envelope)); this.key=key; this.salt=salt; this.retireLegacy();
  }
  async unlock(password) {
    const raw=this.storage.getItem(STORAGE_KEY);
    const envelope=validateEnvelope(parseJSON(raw));
    const key=await deriveKey(password,envelope.salt);
    const db=await decryptDB(envelope,key);
    this.raw=raw; this.key=key; this.salt=envelope.salt;
    return db;
  }
  async commit(raw) {
    const write=()=>{
      if (this.storage.getItem(STORAGE_KEY) !== this.raw) fail('另一個分頁已更新資料，請重新解鎖後再試');
      if(this.raw===null && this.storage.getItem(LEGACY_KEY)!==this.legacyRaw) fail('舊版資料已在其他分頁變更，請重新開啟');
      this.storage.setItem(STORAGE_KEY,raw);
      if (this.storage.getItem(STORAGE_KEY) !== raw) fail('無法確認儲存成功');
      this.raw=raw;
    };
    if(typeof window!=='undefined' && globalThis.navigator?.locks) await navigator.locks.request('life-in-order-vault-write',write);
    else write();
  }
  async save(data) {
    if (this.protected && !this.key) fail('請先解鎖');
    const clean=validateDB(data);
    const raw=this.protected?JSON.stringify(await encryptDB(clean,this.key,this.salt)):
      JSON.stringify({format:PLAIN_FORMAT,version:1,data:clean});
    this.pending=raw;
    await this.commit(raw);
    this.pending=null;
    this.retireLegacy();
  }
  retireLegacy() {
    // Retire only the exact source after its full replacement has been written and verified.
    if(this.legacyRaw!==null&&this.storage.getItem(LEGACY_KEY)===this.legacyRaw){
      this.storage.removeItem(LEGACY_KEY);this.legacyRaw=null;
    }
  }
  async disablePassword(currentPassword,data) {
    if(!this.protected||!this.key) fail('請先解鎖');
    await openBackup(validateEnvelope(parseJSON(this.raw)),currentPassword);
    const raw=JSON.stringify({format:PLAIN_FORMAT,version:1,data:validateDB(data)});
    // A single atomic replacement: no delete-first transition or empty intermediate record.
    await this.commit(raw);
    this.lock(); this.pending=null;
  }
  async changePassword(currentPassword,newPassword,data) {
    validatePassword(newPassword);
    await openBackup(validateEnvelope(parseJSON(this.raw)),currentPassword);
    const salt=b64(crypto.getRandomValues(new Uint8Array(16)));
    const key=await deriveKey(newPassword,salt);
    const envelope=await encryptDB(data,key,salt);
    await decryptDB(envelope,key);
    await this.commit(JSON.stringify(envelope)); this.key=key; this.salt=salt;
  }
  lock() { this.key=null; this.salt=null; }
}
