/* Service worker: la app funciona sin internet.
   Estrategia: red primero (máx 3 s) para recibir actualizaciones; si no hay red, usa la copia local. */
const VERSION='misfinanzas-v2.1.0';
const ASSETS=['./','./index.html','./app.js','./app.css','./manifest.json','./icon-180.png','./icon-192.png','./icon-512.png'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(VERSION).then(c=>c.addAll(ASSETS)).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==VERSION).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{
  const req=e.request;if(req.method!=='GET'||new URL(req.url).origin!==location.origin)return;
  e.respondWith((async()=>{
    const cache=await caches.open(VERSION);
    try{
      const net=await Promise.race([fetch(req),new Promise((_,rej)=>setTimeout(()=>rej(new Error('timeout')),3000))]);
      if(net&&net.ok&&net.type==='basic')cache.put(req,net.clone());
      return net;
    }catch(_){
      return (await cache.match(req,{ignoreSearch:true}))||(req.mode==='navigate'?await cache.match('./index.html'):Response.error());
    }})());
});
