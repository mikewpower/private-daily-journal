"use strict";
// The publishable key is intentionally public; user JWTs enforce database RLS.
const SUPABASE_URL = "https://cbwadpktewferuwesnxr.supabase.co";
const SUPABASE_KEY = "sb_publishable_fSRcfNA7pswfU7jNCL-RnQ_g_Om-mV8";
const ITERATIONS = 310000, LOCK_MS = 5 * 60 * 1000, POLL_MS = 30000;
const META = "id,entry_date,created_at,updated_at,version", FULL = META + ",salt,iv,ciphertext";
const MAX_PHOTOS = 3, MAX_PHOTO_BYTES = 350000;
const $ = id => document.getElementById(id);
const show = (id, yes = true) => $(id).classList.toggle("hidden", !yes);
const text = (id, value) => { $(id).textContent = value; };
const enc = new TextEncoder(), dec = new TextDecoder();
let session = null, refreshing = null, password = null, unlocked = false;
let cache = new Map(), activeId = null, activeVersion = null, photos = [], dirty = false, conflict = false;
let busy = false, syncPromise = null, epoch = 0, lastAction = Date.now(), noticeTimer, pendingDraft = null, lockPending = false;
const prompts = ["What is one thing you want to remember about today?", "What surprised you today?", "What felt meaningful, even in a small way?", "What are you grateful for right now?", "What would make tomorrow a little better?", "What did you learn about yourself today?"];
let promptIndex = new Date().getDate() % prompts.length;

function notify(message, duration=5500) { clearTimeout(noticeTimer); text("notice", message); show("notice"); noticeTimer=setTimeout(()=>show("notice",false),duration); }
function localDate(d=new Date()) { return [d.getFullYear(),String(d.getMonth()+1).padStart(2,"0"),String(d.getDate()).padStart(2,"0")].join("-"); }
function prettyDate(s) { return new Date(s+"T12:00:00").toLocaleDateString(undefined,{weekday:"short",month:"short",day:"numeric",year:"numeric"}); }
function timeLabel(s) { return s ? new Date(s).toLocaleTimeString(undefined,{hour:"numeric",minute:"2-digit"}) : ""; }
function setSync(message, state="ok") { text("syncText",message); text("mobileSyncText",message); $("syncBadge").dataset.state=state; $("mobileSyncBadge").dataset.state=state; }
function status(message,state="ok") { text("saveStatus",message); $("saveStatus").dataset.state=state; }
function checkEpoch(g) { if(g!==epoch) throw new Error("Journal was locked or signed out."); }
function validDate(s) { return typeof s==="string" && /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s+"T00:00:00Z")) && new Date(s+"T00:00:00Z").toISOString().slice(0,10)===s; }
function uuid(s) { return typeof s==="string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s); }
function b64(bytes) { let bin=""; for(let i=0;i<bytes.length;i+=0x8000) bin+=String.fromCharCode(...bytes.subarray(i,i+0x8000)); return btoa(bin); }
function fromB64(s) { return Uint8Array.from(atob(s), c=>c.charCodeAt(0)); }
async function keyFor(p,salt) {
  const m=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveKey"]);
  return crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:ITERATIONS,hash:"SHA-256"},m,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
async function encryptText(str,p) {
  const salt=crypto.getRandomValues(new Uint8Array(16)), iv=crypto.getRandomValues(new Uint8Array(12));
  const cipher=await crypto.subtle.encrypt({name:"AES-GCM",iv},await keyFor(p,salt),enc.encode(str));
  return {salt:b64(salt),iv:b64(iv),ciphertext:b64(new Uint8Array(cipher)),version:1};
}
async function decryptText(row,p) {
  const salt=fromB64(row.salt), iv=fromB64(row.iv);
  if(salt.length!==16||iv.length!==12||Number(row.version??1)!==1) throw new Error("Unsupported encryption format.");
  const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv},await keyFor(p,salt),fromB64(row.ciphertext));
  return dec.decode(plain);
}
function normalizePayload(obj) {
  if(!obj || typeof obj!=="object" || Array.isArray(obj)) throw new Error("Invalid journal entry.");
  const result={title: typeof obj.title==="string"?obj.title:"", mood: typeof obj.mood==="string"?obj.mood:"", body:typeof obj.body==="string"?obj.body:"", photos:[]};
  if(obj.photos!==undefined) {
    if(!Array.isArray(obj.photos)||obj.photos.length>MAX_PHOTOS) throw new Error("Unsupported photo attachment.");
    for(const photo of obj.photos) {
      if(typeof photo!=="string"||photo.length>Math.ceil(MAX_PHOTO_BYTES*4/3)+50||!/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(photo)) throw new Error("Invalid photo attachment.");
      result.photos.push(photo);
    }
  }
  return result;
}
async function decipher(row,p) { return normalizePayload(JSON.parse(await decryptText(row,p))); }

class ApiError extends Error { constructor(message,statusCode,code) { super(message); this.statusCode=statusCode; this.code=code; } }
async function request(path,{method="GET",body,token,prefer}={}) {
  const headers={apikey:SUPABASE_KEY,Accept:"application/json"};
  if(token) headers.Authorization="Bearer "+token;
  if(body!==undefined) headers["Content-Type"]="application/json";
  if(prefer) headers.Prefer=prefer;
  const ctl=new AbortController(), timer=setTimeout(()=>ctl.abort(),20000);
  try {
    const response=await fetch(SUPABASE_URL+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),cache:"no-store",redirect:"error",credentials:"omit",referrerPolicy:"no-referrer",signal:ctl.signal});
    const raw=await response.text(); let data=null;
    if(raw) { try {data=JSON.parse(raw);} catch { throw new ApiError("Unexpected response from Supabase.",response.status); } }
    if(!response.ok) throw new ApiError(data?.message||data?.msg||data?.error_description||"Request failed ("+response.status+").",response.status,data?.code||data?.error_code);
    return data;
  } catch(e) { if(e.name==="AbortError") throw new Error("Connection timed out. Please try again."); if(e instanceof TypeError) throw new Error("Cannot reach Supabase. Check your connection or browser extensions."); throw e; }
  finally {clearTimeout(timer);}
}
function makeSession(data) {
  if(!uuid(data?.user?.id)||!data.access_token||!data.refresh_token) throw new Error("Supabase did not return a valid sign-in session.");
  return {userId:data.user.id,token:data.access_token,refresh:data.refresh_token,expires:Date.now()+Number(data.expires_in||3600)*1000};
}
async function accessToken(force=false) {
  const s=session;
  if(!s) throw new Error("Please sign in again.");
  if(!force&&Date.now()<s.expires-60000) return s.token;
  if(!refreshing) {
    refreshing=(async()=>{
      const data=await request("/auth/v1/token?grant_type=refresh_token",{method:"POST",body:{refresh_token:s.refresh}});
      const next=makeSession(data);
      if(session!==s||next.userId!==s.userId) throw new Error("Session changed; please sign in again.");
      Object.assign(s,next); return s.token;
    })().finally(()=>{refreshing=null;});
  }
  return refreshing;
}
async function db(table,params={},options={}) {
  const s=session, token=await accessToken();
  const path="/rest/v1/"+table+"?"+new URLSearchParams(params);
  try {return await request(path,{...options,token});}
  catch(e) {
    if(e.statusCode!==401 || session!==s) throw e;
    // A 401 is rejected before the write; retry once after renewing the access token.
    return request(path,{...options,token:await accessToken(true)});
  }
}
function ownParams(extra={}) { if(!session) throw new Error("Sign in again."); return {...extra,user_id:"eq."+session.userId}; }
function editParams(id,updated) { return ownParams({id:"eq."+id,updated_at:"eq."+updated,select:FULL}); }
async function fetchMeta(g) {
  let rows=[], last="";
  for(;;) {
    checkEpoch(g);
    const result=await db("journal_entries",ownParams({select:META,order:"id.asc",limit:"100",...(last?{id:"gt."+last}:{})}));
    if(!Array.isArray(result)) throw new Error("Could not load journal archive.");
    if(!result.length) break;
    rows.push(...result);
    const next=result.at(-1).id; if(!uuid(next)||next===last) throw new Error("Unexpected archive page."); last=next;
  }
  checkEpoch(g); return rows;
}
async function fetchRow(id) {
  const result=await db("journal_entries",ownParams({select:FULL,id:"eq."+id,limit:"1"}));
  return result?.[0]||null;
}
async function verifyVault(p,g) {
  let rows=await db("journal_vaults",ownParams({select:"salt,iv,verifier",limit:"1"}));
  checkEpoch(g);
  if(rows.length) {
    let plain;
    try {plain=await decryptText({...rows[0],ciphertext:rows[0].verifier},p);}
    catch {throw new Error("Incorrect vault password, or the vault verifier is damaged.");}
    if(plain!=="private-journal-vault-check-v1") throw new Error("Incorrect vault password.");
    return;
  }
  // Never silently create a new verifier if existing data cannot be decrypted.
  const example=await db("journal_entries",ownParams({select:FULL,limit:"1"})); checkEpoch(g);
  if(example.length) { try {await decipher(example[0],p);} catch {throw new Error("Existing entries cannot be decrypted with this password.");} }
  else if(p.length<12) throw new Error("Choose a vault password of at least 12 characters.");
  const v=await encryptText("private-journal-vault-check-v1",p); checkEpoch(g);
  await db("journal_vaults",{},{method:"POST",body:{user_id:session.userId,salt:v.salt,iv:v.iv,verifier:v.ciphertext},prefer:"return=minimal"});
}
function setBusy(value) {
  busy=value;
  for(const id of ["login","unlock","signout","lock","newEntry","archiveNewEntry","refresh","saveEntry","mobileSave","deleteEntry","reloadEntry","saveCopy","exportBackup","importBackup","photos","entryTitle","entryBody","entryDate","mood"]) $(id).disabled=value;
  for(const b of $("photoList").querySelectorAll("button"))b.disabled=value;
  if(!value) { $("deleteEntry").disabled=!activeId; $("photos").disabled=photos.length>=MAX_PHOTOS; }
}
async function action(fn,label) {
  if(busy) return;
  setBusy(true);
  try {await fn();}
  catch(e) {notify(label+": "+e.message,8500); if(unlocked&&dirty) status("Unsaved","error");}
  finally {setBusy(false); if(lockPending&&unlocked) {lockPending=false; void lockVault(true);} }
}
// Mobile navigation is presentation-only: switching tabs preserves the live draft.
function setMobilePane(pane,scroll=false) {
  if(!["write","entries","backups"].includes(pane))return;
  document.body.dataset.mobilePane=pane;
  for(const [id,key] of [["navWrite","write"],["navEntries","entries"],["navBackups","backups"]]) {
    $(id).setAttribute("aria-pressed",String(pane===key));
  }
  if(scroll&&window.matchMedia?.("(max-width: 800px)")?.matches)window.scrollTo({top:0,behavior:"auto"});
}
function setView(view) {
  show("authView",view==="auth");show("vaultView",view==="vault");show("journalView",view==="journal");
  show("signout",view!=="auth");show("lock",view==="journal");show("syncBadge",view==="journal");
  show("mobileNav",view==="journal"); document.body.dataset.journalOpen=String(view==="journal");
  if(view==="journal")setMobilePane("write",true);
}
async function signIn() {
  const email=$("email").value.trim(), p=$("accountPassword").value;
  if(!email||!p) throw new Error("Enter your account email and password.");
  const result=await request("/auth/v1/token?grant_type=password",{method:"POST",body:{email,password:p}});
  session=makeSession(result); $("accountPassword").value="";
  if(pendingDraft?.userId!==session.userId) pendingDraft=null;
  epoch++; show("notice",false); setView("vault"); $("vaultPassword").focus();
}
async function unlockVault() {
  await waitForSync();
  const p=$("vaultPassword").value, g=++epoch;
  if(!p) throw new Error("Enter your vault password.");
  if(!window.isSecureContext||!crypto.subtle) throw new Error("Open the journal over HTTPS.");
  await verifyVault(p,g); checkEpoch(g);
  password=p; $("vaultPassword").value=""; unlocked=true; lastAction=Date.now();
  setView("journal"); text("todayLabel",prettyDate(localDate())); text("promptText",prompts[promptIndex]);
  clearEditor(); setSync("Syncing…","busy");
  try {await syncArchive(true);}
  catch(e) {setSync("Sync unavailable","error"); notify("Vault unlocked, but archive sync failed: "+e.message,8500);}
  if(pendingDraft?.userId===session.userId) {
    try {
      const draft=JSON.parse(await decryptText(pendingDraft.encrypted,p));
      checkEpoch(g); pendingDraft=null;
      activeId=draft.activeId;activeVersion=draft.activeVersion;
      fillEditor(draft.entryDate,normalizePayload(draft.payload)); setDirty(true); markConflictIfNeeded();renderList();
      notify("Your unsaved draft was recovered from this session.");
    } catch {notify("The temporary draft could not be recovered. It has not been restored.",8500);}
  }
}
function warnUnload(e) {if(dirty){e.preventDefault();e.returnValue="";}}
function setDirty(value) {
  dirty=value;
  if(value) {window.addEventListener("beforeunload",warnUnload);status("Unsaved","dirty");}
  else {window.removeEventListener("beforeunload",warnUnload);status(activeId?"Saved":"Ready");}
}
function capturePayload() { return {title:$("entryTitle").value,mood:$("mood").value,body:$("entryBody").value,photos:[...photos]}; }
function editorSnapshot() { return {activeId,activeVersion,entryDate:$("entryDate").value,payload:capturePayload()}; }
function clearSensitive() {
  epoch++; password=null; unlocked=false; cache.clear(); activeId=null; activeVersion=null;photos=[];conflict=false;lockPending=false;
  $("entryTitle").value=""; $("entryBody").value=""; $("entryDate").value=""; $("mood").value=""; $("vaultPassword").value="";
  $("search").value=""; $("dateFilter").value=""; $("photos").value=""; $("importBackup").value="";
  $("photoList").replaceChildren(); $("entryList").replaceChildren();text("entryCount","");text("editorHeading","");text("wordCount","");
  show("conflict",false);setDirty(false);show("notice",false);
}
async function lockVault(automatic=false) {
  if(!unlocked) return;
  if(busy) {lockPending=true;return;}
  setBusy(true);
  const draft=dirty?editorSnapshot():null, p=password, uid=session?.userId;
  clearSensitive();setView("vault");
  try {if(draft) pendingDraft={userId:uid,encrypted:await encryptText(JSON.stringify(draft),p)};}
  catch {notify("Could not protect the unsaved draft. Unsaved changes may have been lost.",10000);}
  finally {setBusy(false);$("vaultPassword").focus();}
  if(automatic&&(!draft||pendingDraft)) notify("Vault locked after 5 minutes of inactivity."+(draft&&pendingDraft?" Unsaved draft protected until you unlock this tab.":""));
}
async function signOut() {
  if((dirty||pendingDraft)&&!confirm("Sign out and discard any unsaved draft? Saved entries will remain in Supabase."))return;
  const s=session; clearSensitive();pendingDraft=null; session=null;setView("auth");$("accountPassword").value="";
  try {if(s?.token)await request("/auth/v1/logout?scope=local",{method:"POST",token:s.token});}
  catch {notify("Signed out locally. The server could not be reached to revoke this session.");}
}
function updateWords() {const n=$("entryBody").value.trim().split(/\s+/).filter(Boolean).length;text("wordCount",n+" "+(n===1?"word":"words"));}
function renderPhotos() {
  const list=$("photoList"); list.replaceChildren();
  photos.forEach((src,i)=>{
    const figure=document.createElement("div");figure.className="photo";
    const img=document.createElement("img");img.src=src;img.alt="Attached photo "+(i+1);
    const b=document.createElement("button");b.className="quiet danger";b.textContent="Remove";b.disabled=busy;b.onclick=()=>{if(!unlocked||busy)return;photos.splice(i,1);renderPhotos();setDirty(true);};
    figure.append(img,b);list.append(figure);
  });
  $("photos").disabled=busy||photos.length>=MAX_PHOTOS;
}
function fillEditor(date,payload) {
  $("entryDate").value=date; $("entryTitle").value=payload.title; $("mood").value=payload.mood; $("entryBody").value=payload.body;
  photos=[...payload.photos];text("editorKicker",activeId?prettyDate(date):"NEW ENTRY");text("editorHeading",activeId?"Edit entry":"Today's thoughts");
  $("deleteEntry").disabled=busy||!activeId;renderPhotos();updateWords();
}
function clearEditor(date=localDate()) {
  activeId=null;activeVersion=null;conflict=false;show("conflict",false);
  fillEditor(date,{title:"",mood:"",body:"",photos:[]});setDirty(false);renderList();
}
function loadEditor(item) {
  activeId=item.row.id;activeVersion=item.row.updated_at;conflict=false;show("conflict",false);
  fillEditor(item.row.entry_date,item.payload);setDirty(false);renderList();
}
function maybeDiscard() {return !dirty||confirm("Discard unsaved changes to this entry?");}
function openEntry(id) {
  if(busy||!unlocked||!maybeDiscard())return;
  const item=cache.get(id);if(!item?.payload){notify("This entry could not be decrypted. It has not been modified.");return;}loadEditor(item);setMobilePane("write",true);
}
function markConflictIfNeeded() {
  conflict=Boolean(activeId&&cache.get(activeId)?.row.updated_at!==activeVersion);
  show("conflict",conflict); if(conflict)status("Conflict","error");
}
function renderList() {
  const list=$("entryList"); list.replaceChildren();
  const query=$("search").value.trim().toLocaleLowerCase(), filter=$("dateFilter").value;
  const sorted=[...cache.values()].sort((a,b)=>b.row.entry_date.localeCompare(a.row.entry_date)||b.row.created_at.localeCompare(a.row.created_at)||b.row.id.localeCompare(a.row.id));
  const visible=sorted.filter(({row,payload})=> (!filter||row.entry_date===filter)&&(!query||((payload?.title||"")+" "+(payload?.body||"")+" "+(payload?.mood||"")+" "+row.entry_date).toLocaleLowerCase().includes(query)));
  text("entryCount",visible.length+" of "+sorted.length+" "+(sorted.length===1?"entry":"entries"));
  if(!visible.length) {const p=document.createElement("p");p.className="fine";p.textContent=sorted.length?"No matching entries.":"Your journal is ready for its first entry.";list.append(p);return;}
  let group="";
  for(const item of visible) {
    if(item.row.entry_date!==group) {group=item.row.entry_date;const h=document.createElement("div");h.className="entry-group";h.textContent=prettyDate(group);list.append(h);}
    const b=document.createElement("button");b.className="entry-item"+(item.row.id===activeId?" active":"");b.type="button";
    const small=document.createElement("small");small.textContent=[timeLabel(item.row.created_at),item.payload?.mood,item.payload?.photos.length?item.payload.photos.length+" photo"+(item.payload.photos.length===1?"":"s"):""].filter(Boolean).join(" · ");
    const title=document.createElement("strong");title.textContent=item.payload?item.payload.title||"Untitled entry":"Unable to decrypt";
    const excerpt=document.createElement("span");excerpt.className="excerpt";excerpt.textContent=item.payload?.body||"";
    b.append(small,title,excerpt);b.onclick=()=>openEntry(item.row.id);list.append(b);
  }
}
async function syncArchive(force=false) {
  if(!unlocked||(!force&&busy))return;
  if(syncPromise) return syncPromise;
  const g=epoch,p=password;
  syncPromise=(async()=>{
    setSync("Syncing…","busy");
    const metadata=await fetchMeta(g), next=new Map();
    for(const meta of metadata) {
      checkEpoch(g);const existing=cache.get(meta.id);
      if(existing&&existing.row.updated_at===meta.updated_at&&existing.payload){next.set(meta.id,existing);continue;}
      const row=await fetchRow(meta.id);checkEpoch(g);if(!row)continue;
      let payload=null;try{payload=await decipher(row,p);}catch{}checkEpoch(g);
      next.set(row.id,{row,payload});
    }
    checkEpoch(g);cache=next;
    if(activeId) {
      const item=cache.get(activeId);
      if(item?.row.updated_at!==activeVersion) {
        if(dirty||busy&&!force) markConflictIfNeeded();
        else if(item?.payload)loadEditor(item);
        else if(!item){clearEditor();notify("This entry was deleted on another device.");}
        else markConflictIfNeeded();
      }
    }
    renderList();const unreadable=[...cache.values()].filter(item=>!item.payload).length;
    setSync(unreadable?unreadable+" unreadable":"Synced "+timeLabel(new Date().toISOString()),unreadable?"error":"ok");
  })().catch(e=>{if(g===epoch)setSync("Sync unavailable","error");throw e;}).finally(()=>{syncPromise=null;});
  return syncPromise;
}
async function waitForSync() {if(syncPromise)try{await syncPromise;}catch{}}
async function saveEntry(asCopy=false) {
  await waitForSync(); const g=epoch;
  const date=$("entryDate").value,payload=capturePayload();
  if(!validDate(date))throw new Error("Choose a valid journal date.");
  if(!payload.title.trim()&&!payload.body.trim()&&!payload.photos.length)throw new Error("Write something or add a photo before saving.");
  if(payload.body.length>100000||payload.title.length>140)throw new Error("This entry exceeds the text limit.");
  if(!asCopy&&conflict)throw new Error("Reload the latest entry or save your draft as a new entry.");
  status("Encrypting…");const encrypted=await encryptText(JSON.stringify(payload),password);checkEpoch(g);
  const updating=activeId&&!asCopy, body={entry_date:date,...encrypted,updated_at:new Date().toISOString()};
  let rows;
  if(updating) {
    rows=await db("journal_entries",editParams(activeId,activeVersion),{method:"PATCH",body,prefer:"return=representation"});
    if(!rows?.length){conflict=true;show("conflict");throw new Error("This entry was changed or deleted elsewhere. Your unsaved draft remains here.");}
  } else {
    const id=crypto.randomUUID();
    rows=await db("journal_entries",{select:FULL},{method:"POST",body:{id,user_id:session.userId,...body},prefer:"return=representation"});
  }
  checkEpoch(g);if(!rows?.[0])throw new Error("No saved entry was returned. Refresh before trying again.");
  const row=rows[0];cache.set(row.id,{row,payload});loadEditor(cache.get(row.id));setSync("Just saved");notify("Entry encrypted and saved.");
  try{await syncArchive(true);}catch{notify("Entry saved. Archive refresh will retry automatically.");}
}
async function deleteEntry() {
  if(!activeId||!confirm("Permanently delete this saved journal entry?"))return;
  await waitForSync(); const g=epoch;
  const rows=await db("journal_entries",editParams(activeId,activeVersion),{method:"DELETE",prefer:"return=representation"});
  checkEpoch(g);
  if(!rows?.length){conflict=true;show("conflict");throw new Error("The entry changed elsewhere. Reload it before deleting.");}
  cache.delete(activeId);clearEditor();notify("Entry deleted.");
}
function fileToImage(file) {
  return new Promise((resolve,reject)=>{const reader=new FileReader();reader.onerror=()=>reject(new Error("Could not read photo."));reader.onload=()=>{const img=new Image();img.onload=()=>resolve(img);img.onerror=()=>reject(new Error("Unsupported image. Use a JPEG, PNG or WebP photo."));img.src=reader.result;};reader.readAsDataURL(file);});
}
async function preparePhoto(file) {
  if(!["image/jpeg","image/png","image/webp"].includes(file.type)||file.size>20*1024*1024)throw new Error("Choose a JPEG, PNG or WebP photo under 20 MB.");
  const image=await fileToImage(file);let scale=Math.min(1,1440/Math.max(image.naturalWidth,image.naturalHeight));
  if(!image.naturalWidth||!image.naturalHeight)throw new Error("Invalid image.");
  const canvas=document.createElement("canvas"); let jpg;
  for(let i=0;i<7;i++) {
    canvas.width=Math.max(1,Math.round(image.naturalWidth*scale));canvas.height=Math.max(1,Math.round(image.naturalHeight*scale));
    const ctx=canvas.getContext("2d");ctx.fillStyle="white";ctx.fillRect(0,0,canvas.width,canvas.height);ctx.drawImage(image,0,0,canvas.width,canvas.height);
    jpg=canvas.toDataURL("image/jpeg",.78);
    if(jpg.length<=Math.ceil(MAX_PHOTO_BYTES*4/3)+24)return jpg;
    scale*=.75;
  }
  throw new Error("Photo could not be compressed enough. Choose a smaller image.");
}
async function addPhotos(files) {
  const g=epoch; const next=[...photos], available=MAX_PHOTOS-photos.length;
  for(const file of files) {
    if(next.length>=MAX_PHOTOS)break;
    next.push(await preparePhoto(file));checkEpoch(g);
  }
  photos=next;renderPhotos();setDirty(true);
  if(files.length>available)notify("Only three photos are allowed for each entry.");
}
async function exportBackup() {
  await waitForSync();const g=epoch;
  const metadata=await fetchMeta(g), entries=[];
  for(const m of metadata){const row=await fetchRow(m.id);checkEpoch(g);if(!row||row.updated_at!==m.updated_at)throw new Error("An entry changed during export. Retry the backup.");entries.push(row);}
  const blob=new Blob([JSON.stringify({format:"private-journal-encrypted-backup",version:2,exported_at:new Date().toISOString(),entries})],{type:"application/json"});
  const url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="private-journal-backup-"+localDate()+".json";document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);
  notify("Encrypted backup exported: "+entries.length+" entries."+(blob.size>150*1024*1024?" This file exceeds the 150 MB restore limit; contact support before restoring.":""));
}
function validBackupRow(r) {
  return r&&uuid(r.id)&&validDate(r.entry_date)&&Number(r.version??1)===1&&typeof r.salt==="string"&&r.salt.length===24&&typeof r.iv==="string"&&r.iv.length===16&&typeof r.ciphertext==="string"&&r.ciphertext.length<=4000000&&typeof r.created_at==="string"&&Number.isFinite(Date.parse(r.created_at));
}
async function importBackup(file) {
  if(!file||file.size>150*1024*1024)throw new Error("Choose an encrypted journal backup under 150 MB.");
  await waitForSync(); const g=epoch, parsed=JSON.parse(await file.text());
  if(parsed?.format!=="private-journal-encrypted-backup"||![1,2].includes(parsed.version)||!Array.isArray(parsed.entries)||!parsed.entries.length)throw new Error("This is not a supported non-empty journal backup.");
  const unique=new Set();for(const row of parsed.entries) {
    if(!validBackupRow(row)||unique.has(row.id))throw new Error("The backup contains invalid or duplicate entry IDs.");unique.add(row.id);
    try{await decipher(row,password);}catch{throw new Error("Backup contains an entry that cannot be decrypted with this vault password. Nothing was imported.");}
    checkEpoch(g);
  }
  const existing=new Set((await fetchMeta(g)).map(row=>row.id));
  const candidates=parsed.entries.filter(r=>!existing.has(r.id));
  if(!candidates.length){notify("All entries from this backup are already present. No changes made.");return;}
  if(!confirm("Restore "+candidates.length+" missing entries? "+(parsed.entries.length-candidates.length)+" existing IDs will be skipped. Nothing will be overwritten."))return;
  let count=0;
  try {
    for(const r of candidates) {
      checkEpoch(g);
      const row={id:r.id,user_id:session.userId,entry_date:r.entry_date,salt:r.salt,iv:r.iv,ciphertext:r.ciphertext,version:1,created_at:new Date(r.created_at).toISOString(),updated_at:new Date().toISOString()};
      const response=await db("journal_entries",{on_conflict:"id",select:"id"},{method:"POST",body:row,prefer:"resolution=ignore-duplicates,return=representation"});
      count+=response?.length||0;
    }
  } catch(e) {throw new Error(count+" entries imported before interruption. Retry safely to merge the rest. "+e.message);}
  finally {try{await syncArchive(true);}catch{}}
  notify(count+" missing entries restored. Existing entries were not overwritten.");
}
// User actions and lock/sync lifecycle.
$("authForm").onsubmit=e=>{e.preventDefault();void action(signIn,"Sign in failed");};
$("vaultForm").onsubmit=e=>{e.preventDefault();void action(unlockVault,"Could not unlock");};
$("lock").onclick=()=>void lockVault();
$("signout").onclick=()=>void action(signOut,"Sign out");
function startEntry(){if(!busy&&unlocked&&maybeDiscard()){clearEditor();setMobilePane("write",true);}}
$("newEntry").onclick=startEntry;
$("archiveNewEntry").onclick=startEntry;
$("navWrite").onclick=()=>{if(unlocked)setMobilePane("write",true);};
$("navEntries").onclick=()=>{if(unlocked)setMobilePane("entries",true);};
$("navBackups").onclick=()=>{if(unlocked)setMobilePane("backups",true);};
$("mobileSave").onclick=()=>{if(unlocked&&!busy)void action(()=>saveEntry(),"Save failed");};
$("refresh").onclick=()=>void action(()=>syncArchive(true),"Refresh failed");
$("saveEntry").onclick=()=>void action(()=>saveEntry(),"Save failed");
$("saveCopy").onclick=()=>void action(()=>saveEntry(true),"Could not save copy");
$("reloadEntry").onclick=()=>{if(!maybeDiscard())return;const item=cache.get(activeId);if(item?.payload)loadEditor(item);else clearEditor();};
$("deleteEntry").onclick=()=>void action(deleteEntry,"Delete failed");
$("search").oninput=renderList;$("dateFilter").onchange=renderList;
$("clearFilter").onclick=()=>{$("dateFilter").value="";$("search").value="";renderList();};
$("nextPrompt").onclick=()=>{promptIndex=(promptIndex+1)%prompts.length;text("promptText",prompts[promptIndex]);};
for(const id of ["entryDate","entryTitle","mood","entryBody"]) $(id).addEventListener("input",()=>{if(unlocked){setDirty(true);updateWords();}});
$("photos").onchange=e=>{const files=[...e.target.files];e.target.value="";if(files.length)void action(()=>addPhotos(files),"Photo failed");};
$("exportBackup").onclick=()=>void action(exportBackup,"Backup failed");
$("importBackup").onchange=e=>{const file=e.target.files[0];e.target.value="";if(file)void action(()=>importBackup(file),"Restore failed");};
for(const event of ["pointerdown","keydown","touchstart","input"]) document.addEventListener(event,()=>{if(unlocked)lastAction=Date.now();},{passive:true});
function checkIdle(){if(unlocked&&Date.now()-lastAction>=LOCK_MS)void lockVault(true);}
function backgroundSync(){checkIdle();if(unlocked&&!busy&&!document.hidden&&Date.now()-lastAction<LOCK_MS)void syncArchive().catch(()=>{});}
setInterval(checkIdle,1000);setInterval(backgroundSync,POLL_MS);
document.addEventListener("visibilitychange",()=>{if(!document.hidden)backgroundSync();});window.addEventListener("focus",backgroundSync);
window.addEventListener("online",backgroundSync);
window.addEventListener("pagehide",()=>{if(unlocked){clearSensitive();setView(session?"vault":"auth");}});
try { localStorage.removeItem("sb-cbwadpktewferuwesnxr-auth-token"); } catch {}
// Avoid covering the writing area with the mobile navigation when a keyboard is open.
function updateKeyboardLayout(){
  const viewport=window.visualViewport;
  if(!viewport)return;
  const target=document.activeElement;
  const typing=target?.matches?.('textarea,input:not([type="file"]):not([type="date"])');
  const keyboard=typing&&window.innerHeight-viewport.height>120;
  document.body.dataset.keyboardOpen=String(Boolean(keyboard));
}
window.visualViewport?.addEventListener("resize",updateKeyboardLayout);
document.addEventListener("focusin",updateKeyboardLayout);
document.addEventListener("focusout",()=>setTimeout(updateKeyboardLayout,150));
if("serviceWorker" in navigator && window.isSecureContext) navigator.serviceWorker.register("./sw.js",{updateViaCache:"none"}).then(reg=>reg.update()).catch(()=>{});
setView("auth");
