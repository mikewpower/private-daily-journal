// Retire the V1 cache without caching journal data or serving old app versions.
self.addEventListener("install", e => e.waitUntil(self.skipWaiting()));
self.addEventListener("activate", e => e.waitUntil((async () => {
  const names = await caches.keys();
  await Promise.all(names.filter(n => n.startsWith("private-journal-")).map(n => caches.delete(n)));
  await self.clients.claim();
})()));
