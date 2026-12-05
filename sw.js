const CACHE_NAME="cico-hr-shell-v1";
const APP_SCOPE=new URL("./",self.registration.scope);
const APP_SHELL=["./","./index.html","./manifest.webmanifest","./icon.svg","./icon-192.png","./icon-512.png","./icon-maskable-512.png","./apple-touch-icon.png"];
self.addEventListener("install",event=>{
 event.waitUntil((async()=>{const cache=await caches.open(CACHE_NAME);await cache.addAll(APP_SHELL);await self.skipWaiting()})());
});
self.addEventListener("activate",event=>{
 event.waitUntil((async()=>{const names=await caches.keys();await Promise.all(names.filter(name=>name.startsWith("cico-hr-shell-")&&name!==CACHE_NAME).map(name=>caches.delete(name)));await self.clients.claim()})());
});
self.addEventListener("fetch",event=>{
 const request=event.request;
 if(request.method!=="GET")return;
 const url=new URL(request.url);
 if(url.origin!==self.location.origin)return;
 if(request.mode==="navigate"){
  event.respondWith((async()=>{
   const cache=await caches.open(CACHE_NAME);
   try{
    const response=await fetch(request);
    if(response&&response.ok)await cache.put(new URL("index.html",APP_SCOPE).href,response.clone());
    return response;
   }catch(_){
    return (await cache.match(request))||(await cache.match(new URL("index.html",APP_SCOPE).href))||(await cache.match(new URL("./",APP_SCOPE).href));
   }
  })());
  return;
 }
 const shellUrl=APP_SHELL.map(path=>new URL(path,APP_SCOPE).href);
 if(shellUrl.includes(url.href)){
  event.respondWith((async()=>{const cache=await caches.open(CACHE_NAME);const cached=await cache.match(request);if(cached)return cached;const response=await fetch(request);if(response&&response.ok)await cache.put(request,response.clone());return response})());
 }
});
