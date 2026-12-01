// Cache public application assets only, never records or backups.
const CACHE='life-v3-security-3';
const ASSETS=['./','./index.html','./?v=3.1','./manifest.json','./icon-192.png','./icon-512.png','./style.css?v=3.1','./app.js?v=3.1','./vault.js?v=3.1','./views.js?v=3.1'];
const assetURLs=new Set(ASSETS.map(path=>new URL(path,self.registration.scope).href));
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(ASSETS))));
// Existing secure workers wait for old tabs to close, avoiding mixed code versions.
self.addEventListener('activate',event=>event.waitUntil(
  caches.keys().then(keys=>Promise.all(keys.filter(key=>/^life-v(?:2-tree|3-security-\d+)$/.test(key)&&key!==CACHE).map(key=>caches.delete(key))))
    .then(()=>self.clients.claim())
));
self.addEventListener('fetch',event=>{
  if(event.request.method!=='GET'||!assetURLs.has(event.request.url))return;
  event.respondWith(caches.open(CACHE).then(async cache=>(await cache.match(event.request))||fetch(event.request)));
});
