/* Mis Finanzas — app personal, offline, cifrada.
   Datos: AES-GCM 256 con clave derivada del PIN (PBKDF2-SHA256).
   Se guardan cifrados en IndexedDB y en localStorage (doble copia),
   más puntos de restauración diarios. */
"use strict";
(function(){
const VERSION='2.1.0';
const ITER_DEFAULT=600000;
const LOCK_AFTER_MS=60*1000;
const MAX_SNAPS=20;
const MAX_MONTO=1e12;

/* ================= utilidades ================= */
const NF=new Intl.NumberFormat('es-CO',{style:'currency',currency:'COP',maximumFractionDigits:0});
const fmt=n=>NF.format(Math.round(n||0));
const num=v=>{const n=+String(v??'').replace(/[^\d]/g,'').slice(0,13)||0;return Math.min(n,MAX_MONTO)};
const uid=()=>Date.now().toString(36)+Math.random().toString(36).slice(2,7);
const pad=n=>String(n).padStart(2,'0');
const dstr=d=>d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate());
const today=()=>dstr(new Date());
const ymOf=s=>s.slice(0,7);
const ymNow=()=>today().slice(0,7);
const ymAdd=(ym,k)=>{const [y,m]=ym.split('-').map(Number);const d=new Date(y,m-1+k,1);return d.getFullYear()+'-'+pad(d.getMonth()+1)};
const ymName=ym=>{const [y,m]=ym.split('-').map(Number);return new Date(y,m-1,1).toLocaleDateString('es-CO',{month:'long',year:'numeric'})};
const ymShort=ym=>{const [y,m]=ym.split('-').map(Number);return new Date(y,m-1,1).toLocaleDateString('es-CO',{month:'short'}).replace('.','')+' '+y};
const dayName=s=>{const [y,m,d]=s.split('-').map(Number);return new Date(y,m-1,d).toLocaleDateString('es-CO',{weekday:'long',day:'numeric',month:'long'})};
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const $=s=>document.querySelector(s);
const sum=(a,f)=>a.reduce((t,x)=>t+(+f(x)||0),0);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));

/* ================= registro de errores ================= */
function logErr(e,ctx){
  try{const L=JSON.parse(localStorage.getItem('mf.log')||'[]');
    L.push({t:new Date().toISOString(),ctx:ctx||'',msg:String(e&&e.message||e).slice(0,200)});
    localStorage.setItem('mf.log',JSON.stringify(L.slice(-30)))}catch(_){}
  try{console.error(ctx||'',e)}catch(_){}}
window.addEventListener('error',e=>logErr(e.error||e.message,'window'));
window.addEventListener('unhandledrejection',e=>logErr(e.reason,'promise'));

/* ================= almacenamiento (IndexedDB + localStorage) ================= */
let _db=null;
function idbOpen(){return new Promise((res,rej)=>{
  if(!('indexedDB' in window))return rej(new Error('Sin IndexedDB'));
  const r=indexedDB.open('misfinanzas',1);
  r.onupgradeneeded=()=>{const d=r.result;
    if(!d.objectStoreNames.contains('kv'))d.createObjectStore('kv');
    if(!d.objectStoreNames.contains('snaps'))d.createObjectStore('snaps',{keyPath:'t'})};
  r.onsuccess=()=>{const d=r.result;d.onversionchange=()=>{d.close();_db=null};res(d)};
  r.onerror=()=>rej(r.error);r.onblocked=()=>rej(new Error('IndexedDB bloqueado'))})}
async function db(){if(!_db)_db=await idbOpen();return _db}
function req(store,mode,fn){return db().then(d=>new Promise((res,rej)=>{
  const tx=d.transaction(store,mode);const os=tx.objectStore(store);let out;
  const r=fn(os);if(r)r.onsuccess=()=>{out=r.result};
  tx.oncomplete=()=>res(out);tx.onerror=()=>rej(tx.error);tx.onabort=()=>rej(tx.error||new Error('abort'))}))}
const kvGet=k=>req('kv','readonly',os=>os.get(k)).catch(e=>{logErr(e,'kvGet');return undefined});
const kvSet=(k,v)=>req('kv','readwrite',os=>os.put(v,k));
const kvDel=k=>req('kv','readwrite',os=>os.delete(k)).catch(()=>{});
const snapList=()=>req('snaps','readonly',os=>os.getAll()).then(a=>(a||[]).sort((x,y)=>y.t-x.t)).catch(e=>{logErr(e,'snapList');return[]});
const snapPut=s=>req('snaps','readwrite',os=>os.put(s));
const snapDel=t=>req('snaps','readwrite',os=>os.delete(t));
const snapClear=()=>req('snaps','readwrite',os=>os.clear()).catch(()=>{});
const lsGet=k=>{try{const v=localStorage.getItem(k);return v?JSON.parse(v):undefined}catch(e){logErr(e,'lsGet');return undefined}};
const lsSet=(k,v)=>{localStorage.setItem(k,JSON.stringify(v))};

/* ================= cifrado ================= */
const TE=new TextEncoder(),TD=new TextDecoder();
function b64(buf){const u=new Uint8Array(buf);let s='';for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s)}
const ub64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function deriveKey(pin,saltB64,iter){
  const base=await crypto.subtle.importKey('raw',TE.encode(pin),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:ub64(saltB64),iterations:iter,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function seal(obj,key,salt,iter){
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,TE.encode(JSON.stringify(obj)));
  return{fmt:'misfinanzas',v:2,salt,iter,iv:b64(iv),ct:b64(ct)}}
async function unseal(blob,key){
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:ub64(blob.iv)},key,ub64(blob.ct));
  return JSON.parse(TD.decode(pt))}
const isBlob=b=>b&&typeof b==='object'&&typeof b.iv==='string'&&typeof b.ct==='string'&&typeof b.salt==='string';

/* ================= modelo ================= */
const CAT_IN=['Salario','Ingreso extra','Cobro préstamo','Otro ingreso'];
const CAT_OUT=['Salidas y comida','Gasolina','Suscripciones','Celular','Abono deuda','Préstamo','Otros'];
const ICON={'Salario':'💼','Ingreso extra':'✨','Cobro préstamo':'🤝','Otro ingreso':'➕','Salidas y comida':'🍔','Gasolina':'⛽','Suscripciones':'📺','Celular':'📱','Abono deuda':'📉','Préstamo':'🤝','Otros':'🧾','Ahorro':'🐷','transferencia':'🔁'};
const TIPO_CTA={banco:'Banco',efectivo:'Efectivo',ahorro:'Ahorro'};
const ICO_CTA={banco:'🏦',efectivo:'💵',ahorro:'🐷'};
const BORDER=['Gasolina','Suscripciones','Celular','Ahorro','Abono deuda','Salidas y comida','Otros'];
const PRES_CATS=['Gasolina','Suscripciones','Celular','Ahorro','Otros'];

function seed(){return{v:2,savedAt:0,
  cuentas:[{id:'banco',nombre:'Banco',tipo:'banco',saldoInicial:0},{id:'efectivo',nombre:'Efectivo',tipo:'efectivo',saldoInicial:0},{id:'ahorro',nombre:'Ahorro',tipo:'ahorro',saldoInicial:0}],
  movs:[],
  presupuesto:{ingreso:0,cats:{Gasolina:0,Suscripciones:0,Celular:0,Ahorro:0,Otros:0}},
  deuda:{total:0,plan:{}},
  prestamos:[],activos:[],ultimoRespaldo:null}}

/* Repara cualquier dato raro en lugar de romperse */
function sanitize(d){
  const s=seed();if(!d||typeof d!=='object')return s;
  const str=(v,max=80)=>String(v??'').slice(0,max);
  const n=v=>{v=Math.round(+v);return Number.isFinite(v)&&v>=0&&v<=MAX_MONTO?v:0};
  const date=v=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(v)?v:today();
  const arr=v=>Array.isArray(v)?v:[];
  const seen=new Set();const id=v=>{let x=str(v,40)||uid();while(seen.has(x))x=uid();seen.add(x);return x};
  const ctas=arr(d.cuentas).filter(c=>c&&typeof c==='object').map(c=>({id:id(c.id),nombre:str(c.nombre)||'Cuenta',tipo:TIPO_CTA[c.tipo]?c.tipo:'banco',saldoInicial:n(c.saldoInicial)}));
  s.cuentas=ctas.length?ctas:s.cuentas;
  s.prestamos=arr(d.prestamos).filter(p=>p&&typeof p==='object').map(p=>({id:id(p.id),persona:str(p.persona)||'Sin nombre',monto:n(p.monto),fecha:date(p.fecha)}));
  s.movs=arr(d.movs).filter(m=>m&&typeof m==='object'&&['entrada','salida','transferencia'].includes(m.tipo)&&n(m.monto)>0).map(m=>{
    const o={id:id(m.id),tipo:m.tipo,monto:n(m.monto),fecha:date(m.fecha),cuenta:str(m.cuenta,40),nota:str(m.nota,120)};
    if(m.tipo==='transferencia')o.destino=str(m.destino,40);
    else{const L=m.tipo==='entrada'?CAT_IN:CAT_OUT;o.categoria=L.includes(m.categoria)?m.categoria:(m.tipo==='entrada'?'Otro ingreso':'Otros')}
    if(m.prestamoId)o.prestamoId=str(m.prestamoId,40);return o});
  s.activos=arr(d.activos).filter(a=>a&&typeof a==='object').map(a=>({id:id(a.id),nombre:str(a.nombre)||'Activo',valor:n(a.valor),nota:str(a.nota,120)}));
  const p=d.presupuesto&&typeof d.presupuesto==='object'?d.presupuesto:{};
  s.presupuesto.ingreso=p.ingreso!==undefined?n(p.ingreso):s.presupuesto.ingreso;
  const pc=p.cats&&typeof p.cats==='object'?p.cats:{};
  PRES_CATS.forEach(c=>{if(pc[c]!==undefined)s.presupuesto.cats[c]=n(pc[c])});
  const de=d.deuda&&typeof d.deuda==='object'?d.deuda:{};
  if(de.total!==undefined)s.deuda.total=n(de.total);
  if(de.plan&&typeof de.plan==='object'){s.deuda.plan={};for(const [k,v] of Object.entries(de.plan))if(/^\d{4}-\d{2}$/.test(k)&&n(v))s.deuda.plan[k]=n(v)}
  s.ultimoRespaldo=Number.isFinite(+d.ultimoRespaldo)&&d.ultimoRespaldo?+d.ultimoRespaldo:null;
  s.savedAt=n(d.savedAt);return s}

/* ================= bóveda (estado cifrado) ================= */
let S=null,KEY=null,SALT=null,ITER=ITER_DEFAULT;
let saveChain=Promise.resolve();

async function loadMeta(){return (await kvGet('meta'))||lsGet('mf.meta')}
async function vaultCandidates(){const out=[];const a=await kvGet('vault');if(isBlob(a))out.push(a);const b=lsGet('mf.vault');if(isBlob(b))out.push(b);return out}

async function writeEverywhere(k,v){
  let ok=0;
  try{await kvSet(k,v);ok++}catch(e){logErr(e,'idb '+k)}
  try{lsSet('mf.'+k,v);ok++}catch(e){logErr(e,'ls '+k)}
  if(!ok)throw new Error('No hay dónde guardar');return ok}

function save(){
  if(!S||!KEY)return Promise.resolve();
  S.savedAt=Date.now();
  const data=JSON.parse(JSON.stringify(S));
  saveChain=saveChain.then(async()=>{
    const blob=await seal(data,KEY,SALT,ITER);
    const ok=await writeEverywhere('vault',blob);
    if(ok<2)toast('⚠️ Guardado solo en una copia');
    await autoSnap(blob);
  }).catch(e=>{logErr(e,'save');toast('⚠️ No se pudo guardar. Exporta una copia.',4000)});
  return saveChain}

async function autoSnap(blob){
  try{const L=await snapList();const last=L.find(s=>s.label==='Automático');
    if(last&&dstr(new Date(last.t))===today())await snapDel(last.t); // un punto por día, siempre con lo último de ese día
    await snapPut({t:Date.now(),label:'Automático',blob});
    await pruneSnaps()}catch(e){logErr(e,'autoSnap')}}
async function snapNow(label){try{const blob=await seal(S,KEY,SALT,ITER);await snapPut({t:Date.now(),label,blob});await pruneSnaps()}catch(e){logErr(e,'snapNow')}}
async function pruneSnaps(){const L=await snapList();for(const s of L.slice(MAX_SNAPS))await snapDel(s.t)}

/* ================= pantalla de PIN ================= */
const WEAK=new Set(['123456','654321','000000','111111','222222','333333','444444','555555','666666','777777','888888','999999','121212','112233','123123','012345','098765']);
let padBusy=false;
function showPad({title,sub,onDone,extra=''}){
  $('#app').classList.add('hidden');$('#lock').classList.remove('hidden');
  $('#sheet').classList.add('hidden');
  let pin='';
  $('#lock').innerHTML=`<div class="lockbox"><img class="logo" src="icon-192.png" alt=""><h2>${esc(title)}</h2><p>${esc(sub||'')}</p>
    <div class="dots" id="dots">${'<i></i>'.repeat(6)}</div><p class="lerr" id="lerr"></p>
    <div class="pad" id="pad">${[1,2,3,4,5,6,7,8,9].map(k=>`<button data-k="${k}">${k}</button>`).join('')}<span></span><button data-k="0">0</button><button class="ghost" data-k="del" aria-label="Borrar">⌫</button></div>
    ${extra}</div>`;
  const dots=()=>$('#dots').querySelectorAll('i').forEach((d,i)=>d.classList.toggle('f',i<pin.length));
  const ctl={
    error(msg){pin='';dots();$('#lerr').textContent=msg||'';const d=$('#dots');d.classList.remove('shake');void d.offsetWidth;d.classList.add('shake')},
    busy(b){padBusy=b;$('#pad').setAttribute('aria-busy',b?'true':'false');if(b)$('#lerr').textContent='Verificando…'}};
  const press=async k=>{if(padBusy)return;
    if(k==='del'){pin=pin.slice(0,-1);dots();return}
    if(pin.length>=6)return;pin+=k;dots();$('#lerr').textContent='';
    if(pin.length===6){const p=pin;await sleep(120);try{await onDone(p,ctl)}catch(e){logErr(e,'pad');ctl.busy(false);ctl.error('Algo falló, intenta de nuevo')}}};
  $('#pad').onclick=e=>{const b=e.target.closest('button');if(b)press(b.dataset.k)};
  document.onkeydown=e=>{if($('#lock').classList.contains('hidden'))return;if(/^\d$/.test(e.key))press(e.key);else if(e.key==='Backspace')press('del')};
  return ctl}

function hideLock(){$('#lock').classList.add('hidden');$('#lock').innerHTML='';$('#app').classList.remove('hidden');padBusy=false}

/* --- primera vez --- */
function setupFlow(msg){
  const legacy=lsGet('misfinanzas.v1');
  const ctl=showPad({title:'Crea tu PIN',sub:legacy?'Tus datos actuales se van a cifrar con este PIN.':'6 dígitos. Te lo pedirá cada vez que abras la app.',
    extra:'<button class="link" id="haveBackup">Tengo una copia de seguridad</button>',
    onDone:async(p1,c)=>{
      if(WEAK.has(p1)||/^(\d)\1+$/.test(p1))return c.error('Ese PIN es muy fácil de adivinar');
      showPad({title:'Confirma tu PIN',sub:'Escríbelo otra vez.',onDone:async(p2,c2)=>{
        if(p1!==p2){setupFlow('Los PIN no coinciden, empieza de nuevo');return}
        c2.busy(true);await createVault(p2,legacy?sanitize(legacy):seed());
        if(legacy){try{localStorage.removeItem('misfinanzas.v1')}catch(_){}}
        enterApp();if(legacy)toast('🔒 Listo. Tus datos están cifrados.',3000);else openOnboarding()}})}});
  if(msg)ctl.error(msg);
  $('#haveBackup').onclick=()=>pickFile(f=>restoreFlow(f,true))}

async function createVault(pin,data){
  SALT=b64(crypto.getRandomValues(new Uint8Array(16)));ITER=ITER_DEFAULT;
  KEY=await deriveKey(pin,SALT,ITER);
  const check=await seal({ok:true},KEY,SALT,ITER);
  await writeEverywhere('meta',{salt:SALT,iter:ITER,check,created:Date.now()});
  S=data;await save()}

/* --- desbloqueo --- */
function failState(){return lsGet('mf.fails')||{n:0,until:0}}
function lockFlow(meta){
  S=null;KEY=null;
  const ctl=showPad({title:'Mis Finanzas',sub:'Ingresa tu PIN',extra:'<button class="link" id="forgot">¿Olvidaste tu PIN?</button>',
    onDone:async(pin,c)=>{
      const f=failState();if(Date.now()<f.until)return c.error(`Demasiados intentos. Espera ${Math.ceil((f.until-Date.now())/1000)} s`);
      c.busy(true);
      const ok=await unlock(pin,meta);
      c.busy(false);
      if(!ok){f.n++;if(f.n>=5)f.until=Date.now()+Math.min(30000*2**(f.n-5),15*60000);try{lsSet('mf.fails',f)}catch(_){}
        return c.error(f.n>=5?`PIN incorrecto. Espera ${Math.ceil((f.until-Date.now())/1000)} s`:'PIN incorrecto')}
      try{localStorage.removeItem('mf.fails')}catch(_){}
      enterApp()}});
  $('#forgot').onclick=()=>sheet(`<h2>¿Olvidaste tu PIN?</h2>
    <p class="note">Por seguridad, nadie puede ver tus datos sin el PIN, ni siquiera tú. Si lo olvidaste, tienes dos opciones:</p>
    <p class="note">1. Si tienes una <b>copia de seguridad</b> y recuerdas el PIN que tenías cuando la hiciste, borra todo y luego elige "Tengo una copia de seguridad".</p>
    <p class="note">2. Empezar de cero.</p>
    <div class="btns"><button class="btn danger" id="wipe">Borrar todo y empezar de nuevo</button><button class="btn sec" id="cancel">Volver</button></div>`,
    b=>{b.querySelector('#cancel').onclick=()=>$('#sheet').classList.add('hidden');
      b.querySelector('#wipe').onclick=async()=>{if(!confirm('Se borrarán TODOS los datos de este iPhone. Esto no se puede deshacer. ¿Continuar?'))return;
        if(!confirm('Última confirmación: ¿borrar todo?'))return;await wipeAll();$('#sheet').classList.add('hidden');setupFlow()}})}

async function unlock(pin,meta){
  const key=await deriveKey(pin,meta.salt,meta.iter||ITER_DEFAULT);
  const cands=await vaultCandidates();
  if(meta.check){try{await unseal(meta.check,key)}catch(_){return false}}
  let best=null,okAny=!!meta.check;
  for(const c of cands){try{const d=await unseal(c,key);okAny=true;if(!best||(+d.savedAt||0)>(+best.savedAt||0))best=d}catch(e){logErr(e,'vault ilegible')}}
  if(!okAny)return false;
  KEY=key;SALT=meta.salt;ITER=meta.iter||ITER_DEFAULT;
  let note=null;
  if(!best){for(const s of await snapList()){try{best=await unseal(s.blob,key);note='Recuperamos tus datos del punto de restauración del '+new Date(s.t).toLocaleDateString('es-CO');break}catch(_){}}}
  if(!best){best=seed();note='No se encontraron datos guardados; se empezó de cero.'}
  S=sanitize(best);
  if(!meta.check){try{await writeEverywhere('meta',{salt:SALT,iter:ITER,check:await seal({ok:true},KEY,SALT,ITER),created:Date.now()})}catch(e){logErr(e,'meta')}}
  if(note){await save();setTimeout(()=>toast(note,5000),400)}
  else if(cands.length<2)save(); // repara la copia faltante
  return true}

async function wipeAll(){
  try{await kvDel('vault');await kvDel('meta');await snapClear()}catch(_){}
  ['mf.vault','mf.meta','mf.fails','misfinanzas.v1'].forEach(k=>{try{localStorage.removeItem(k)}catch(_){}});
  S=null;KEY=null}

function lockNow(){saveChain.finally(async()=>{const meta=await loadMeta();
  if(meta)return lockFlow(meta);const v=(await vaultCandidates())[0];if(v)return lockFlow({salt:v.salt,iter:v.iter});location.reload()})}

/* auto-bloqueo al salir de la app */
let hiddenAt=0;
document.addEventListener('visibilitychange',()=>{
  if(document.hidden){hiddenAt=Date.now();if(S&&KEY)save()}
  else if(S&&KEY&&hiddenAt&&Date.now()-hiddenAt>LOCK_AFTER_MS)lockNow()});
window.addEventListener('pagehide',()=>{if(S&&KEY)save()});

/* ================= cálculos ================= */
const cta=id=>S.cuentas.find(c=>c.id===id);
const ctaName=id=>(cta(id)||{nombre:'Cuenta borrada'}).nombre;
const tipoCta=id=>(cta(id)||{}).tipo;
function saldo(c){let s=+c.saldoInicial||0;for(const m of S.movs){
  if(m.tipo==='entrada'&&m.cuenta===c.id)s+=m.monto;
  else if(m.tipo==='salida'&&m.cuenta===c.id)s-=m.monto;
  else if(m.tipo==='transferencia'){if(m.cuenta===c.id)s-=m.monto;if(m.destino===c.id)s+=m.monto}}return s}
const movsMes=ym=>S.movs.filter(m=>ymOf(m.fecha)===ym);
const esAhorro=m=>m.tipo==='transferencia'&&tipoCta(m.destino)==='ahorro'&&tipoCta(m.cuenta)!=='ahorro';
function realCat(list,cat){
  if(cat==='Ahorro')return sum(list.filter(esAhorro),m=>m.monto);
  return sum(list.filter(m=>m.tipo==='salida'&&m.categoria===cat),m=>m.monto)}
function budget(ym){const p=S.presupuesto;const b={...p.cats,'Abono deuda':+(S.deuda.plan[ym]||0)};
  const used=sum(Object.values(b),x=>x);b['Salidas y comida']=Math.max((+p.ingreso||0)-used,0);return b}
const deudaPagada=()=>sum(S.movs.filter(m=>m.tipo==='salida'&&m.categoria==='Abono deuda'),m=>m.monto);
const deudaPend=()=>Math.max((+S.deuda.total||0)-deudaPagada(),0);
const devuelto=p=>sum(S.movs.filter(m=>m.prestamoId===p.id&&m.tipo==='entrada'),m=>m.monto);
const porCobrar=()=>sum(S.prestamos,p=>Math.max(p.monto-devuelto(p),0));
function weekRange(){const d=new Date();const wd=(d.getDay()+6)%7;const a=new Date(d.getFullYear(),d.getMonth(),d.getDate()-wd);const b=new Date(a.getFullYear(),a.getMonth(),a.getDate()+7);return[dstr(a),dstr(b)]}
function totales(){
  const disp=sum(S.cuentas.filter(c=>c.tipo!=='ahorro'),saldo);
  const aho=sum(S.cuentas.filter(c=>c.tipo==='ahorro'),saldo);
  const act=sum(S.activos,a=>a.valor);const cob=porCobrar();const deu=deudaPend();
  return{disp,aho,act,cob,deu,tengo:disp+aho+act+cob,neto:disp+aho+act+cob-deu}}
function estado(cat,b,r){
  if(!b)return['—','neu'];
  if(cat==='Ahorro'||cat==='Abono deuda')return r>=b?['✔ Cumplido','good']:r>0?['En progreso','warn']:['Pendiente','neu'];
  return r>b?['Te pasaste','bad']:r>=.9*b?['Cuidado','warn']:['Vas bien','good']}
const pctBar=(r,b,cls)=>`<div class="bar"><i class="${cls}" style="width:${b?Math.max(0,Math.min(100,r/b*100)):0}%"></i></div>`;

/* ================= navegación y render seguro ================= */
let tab='inicio',ym=ymNow(),filtro='todos';
const TITLES={inicio:'Inicio',movs:'Movimientos',pres:'Presupuesto',cuentas:'Cuentas',patri:'Patrimonio'};
function enterApp(){hideLock();render()}
function render(){
  if(!S)return;
  try{
    $('#ttl').textContent=TITLES[tab];
    $('#mnav').innerHTML=(tab==='movs'||tab==='pres')?`<button data-k="-1" aria-label="Mes anterior">‹</button><span>${ymShort(ym)}</span><button data-k="1" aria-label="Mes siguiente">›</button>`:'';
    $('#mnav').querySelectorAll('button').forEach(b=>b.onclick=()=>{ym=ymAdd(ym,+b.dataset.k);render()});
    $('#view').innerHTML=({inicio:vInicio,movs:vMovs,pres:vPres,cuentas:vCuentas,patri:vPatri})[tab]();
    bindView();
  }catch(e){logErr(e,'render '+tab);
    $('#view').innerHTML=`<div class="card err-card"><h3>Algo no salió bien</h3><p>Tus datos están guardados y a salvo. Prueba una de estas opciones:</p>
      <div class="btns"><button class="btn" id="eRetry">Reintentar</button><button class="btn sec" id="eHome">Ir al inicio</button><button class="btn sec" id="eSnaps">Volver a un punto de restauración</button><button class="btn sec" id="eExp">Exportar copia de seguridad</button></div></div>`;
    $('#eRetry').onclick=render;$('#eHome').onclick=()=>goTab('inicio');$('#eSnaps').onclick=openSnaps;$('#eExp').onclick=exportar}}
function goTab(t){tab=t;document.querySelectorAll('#tabs button').forEach(x=>x.classList.toggle('on',x.dataset.t===t));render();window.scrollTo(0,0)}

/* ================= vistas ================= */
function movRow(m){
  const ic=m.tipo==='transferencia'?ICON.transferencia:(ICON[m.categoria]||'•');
  const t=m.tipo==='transferencia'?`${esc(ctaName(m.cuenta))} → ${esc(ctaName(m.destino))}`:esc(m.categoria);
  const sign=m.tipo==='entrada'?'+':m.tipo==='salida'?'−':'';
  const cls=m.tipo==='entrada'?'pos':m.tipo==='salida'?'':'muted';
  const sub=[m.tipo!=='transferencia'?esc(ctaName(m.cuenta)):'Transferencia',m.nota?esc(m.nota):''].filter(Boolean).join(' · ');
  return `<div class="row" data-mov="${esc(m.id)}"><div class="mv"><div class="ico">${ic}</div><div class="l"><b>${t}</b><small>${sub}</small></div></div><div class="amt ${cls}">${sign}${fmt(m.monto)}</div></div>`}

function vInicio(){
  const T=totales(),cur=ymNow(),L=movsMes(cur),B=budget(cur);
  const ent=sum(L.filter(m=>m.tipo==='entrada'),m=>m.monto),sal=sum(L.filter(m=>m.tipo==='salida'),m=>m.monto);
  const [w0,w1]=weekRange();const lim=B['Salidas y comida']/4.3;
  const gw=sum(S.movs.filter(m=>m.tipo==='salida'&&m.categoria==='Salidas y comida'&&m.fecha>=w0&&m.fecha<w1),m=>m.monto);
  const gm=realCat(L,'Salidas y comida');const qw=lim-gw,qm=B['Salidas y comida']-gm;
  const pag=deudaPagada(),tot=+S.deuda.total||0;
  const last=[...S.movs].sort((a,b)=>b.fecha.localeCompare(a.fecha)||b.id.localeCompare(a.id)).slice(0,5);
  const dias=S.ultimoRespaldo?Math.floor((Date.now()-S.ultimoRespaldo)/864e5):null;
  const ban=S.movs.length&&(dias===null||dias>=7)?`<div class="banner"><span>💾 ${dias===null?'Aún no has hecho':'Hace '+dias+' días no haces'} una copia de seguridad.</span><button class="link" data-go="cuentas">Hacerla</button></div>`:'';
  return `${ban}
  <div class="card hero"><h3>Disponible (bancos + efectivo)</h3><div class="big">${fmt(T.disp)}</div>
    <div class="grid2" style="margin-top:12px"><div class="mini"><small>Ahorro</small><b>${fmt(T.aho)}</b></div><div class="mini"><small>Patrimonio neto</small><b>${fmt(T.neto)}</b></div></div></div>
  <div class="card"><h3>Salidas y comida</h3>
    <div class="grid2"><div class="mini"><small>Te queda esta semana</small><b class="${qw<0?'neg':'pos'}">${fmt(qw)}</b></div><div class="mini"><small>Te queda del mes</small><b class="${qm<0?'neg':''}">${fmt(qm)}</b></div></div>
    ${pctBar(gw,lim,gw>lim?'bad':gw>=.9*lim?'warn':'')}<p class="note">Gastaste ${fmt(gw)} de ${fmt(lim)} esta semana (lunes a domingo).</p></div>
  <div class="card"><h3>${ymName(cur)}</h3>
    <div class="grid2"><div class="mini"><small>Entradas</small><b class="pos">${fmt(ent)}</b></div><div class="mini"><small>Salidas</small><b>${fmt(sal)}</b></div></div></div>
  <div class="card"><h3>Deuda <button class="link" data-go="patri">Ver plan</button></h3>
    <div class="row"><div class="l"><b>${fmt(deudaPend())} pendiente</b><small>Pagado ${fmt(pag)} de ${fmt(tot)}</small></div><div class="tag ${deudaPend()===0&&tot?'good':'neu'}">${tot?Math.round(Math.min(pag/tot,1)*100):0}%</div></div>
    ${pctBar(pag,tot,'good')}</div>
  <div class="card"><h3>Últimos movimientos <button class="link" data-go="movs">Ver todos</button></h3>
    ${last.length?last.map(movRow).join(''):'<div class="empty">Toca <b>+</b> para registrar tu primer movimiento.</div>'}</div>`}

function vMovs(){
  let L=movsMes(ym).sort((a,b)=>b.fecha.localeCompare(a.fecha)||b.id.localeCompare(a.id));
  const ent=sum(L.filter(m=>m.tipo==='entrada'),m=>m.monto),sal=sum(L.filter(m=>m.tipo==='salida'),m=>m.monto);
  if(filtro!=='todos')L=L.filter(m=>m.tipo===filtro);
  const g={};L.forEach(m=>(g[m.fecha]=g[m.fecha]||[]).push(m));
  const ch=[['todos','Todos'],['entrada','Entradas'],['salida','Salidas'],['transferencia','Transferencias']];
  return `<div class="card"><div class="grid2"><div class="mini"><small>Entradas</small><b class="pos">${fmt(ent)}</b></div><div class="mini"><small>Salidas</small><b>${fmt(sal)}</b></div></div>
    <p class="note">Balance del mes: <b class="${ent-sal<0?'neg':'pos'}">${fmt(ent-sal)}</b></p></div>
  <div class="chips">${ch.map(([k,t])=>`<button data-f="${k}" class="${filtro===k?'on':''}">${t}</button>`).join('')}</div>
  ${Object.keys(g).length?Object.entries(g).map(([d,ms])=>`<div class="dayh">${dayName(d)}</div><div class="card" style="margin-top:6px;padding:4px 16px">${ms.map(movRow).join('')}</div>`).join(''):'<div class="card empty">No hay movimientos este mes.</div>'}`}

function vPres(){
  const B=budget(ym),L=movsMes(ym),p=S.presupuesto;
  const ing=sum(L.filter(m=>m.tipo==='entrada'&&(m.categoria==='Salario'||m.categoria==='Ingreso extra')),m=>m.monto);
  const lim=B['Salidas y comida']/4.3;
  const rows=BORDER.map(c=>{const b=+B[c]||0,r=realCat(L,c);const [t,k]=estado(c,b,r);
    const cls=k==='bad'?'bad':k==='warn'&&c!=='Ahorro'&&c!=='Abono deuda'?'warn':k==='good'?'good':'';
    const hint=c==='Salidas y comida'?' <small class="muted">(lo que sobra)</small>':c==='Abono deuda'?' <small class="muted">(del plan)</small>':c==='Ahorro'?' <small class="muted">(a cuentas de ahorro)</small>':'';
    return `<div class="bcat"><div class="top"><span>${ICON[c]} <b>${c}</b>${hint}</span><span class="tag ${k}">${t}</span></div>${pctBar(r,b,cls)}
      <div class="sub"><span>${fmt(r)} de ${fmt(b)}</span><span>${b-r>=0?'Quedan '+fmt(b-r):'Excedido '+fmt(r-b)}</span></div></div>`}).join('');
  return `<div class="card"><h3>Ingresos <button class="link" id="editPres">Editar presupuesto</button></h3>
    <div class="row"><div class="l"><b>Presupuestado</b><small>Recibido este mes: ${fmt(ing)}</small></div><div class="amt">${fmt(p.ingreso)}</div></div></div>
  <div class="card"><h3>Categorías</h3>${rows}</div>
  <div class="card"><h3>Límite semanal de salidas</h3><div class="row"><div class="l"><b>${fmt(lim)} por semana</b><small>${fmt(B['Salidas y comida'])} ÷ 4,3 semanas</small></div></div>
  <p class="note">💡 Cada peso tiene un destino: lo que no va a gastos fijos, ahorro o deuda es tu límite para salir y comer.</p></div>`}

function vCuentas(){
  const T=totales();
  const rows=S.cuentas.map(c=>{const s=saldo(c);return `<div class="row" data-cta="${esc(c.id)}"><div class="mv"><div class="ico">${ICO_CTA[c.tipo]}</div><div class="l"><b>${esc(c.nombre)}</b><small>${TIPO_CTA[c.tipo]}</small></div></div><div class="amt ${s<0?'neg':''}">${fmt(s)}</div></div>`}).join('');
  return `<div class="card hero"><h3>Total en cuentas</h3><div class="big">${fmt(T.disp+T.aho)}</div>
    <div class="grid2" style="margin-top:12px"><div class="mini"><small>Bancos + efectivo</small><b>${fmt(T.disp)}</b></div><div class="mini"><small>Ahorro</small><b>${fmt(T.aho)}</b></div></div></div>
  <div class="card"><h3>Mis cuentas <button class="link" id="addCta">+ Agregar</button></h3>${rows}
    <p class="note">Toca una cuenta para cambiar el nombre o el saldo inicial. Para mover plata entre cuentas (al ahorro, retirar efectivo) usa <b>+ → Transferencia</b>.</p></div>
  <div class="card"><h3>Copia de seguridad</h3>
    <p class="note">La copia sale <b>cifrada con tu PIN</b>: guárdala en iCloud Drive o Archivos. Sin el PIN nadie puede abrirla.</p>
    <p class="note">Última copia: <b>${S.ultimoRespaldo?new Date(S.ultimoRespaldo).toLocaleDateString('es-CO'):'nunca'}</b></p>
    <div class="btns"><button class="btn" id="exp">Exportar copia cifrada</button><button class="btn sec" id="imp">Restaurar una copia</button><button class="btn sec" id="csv">Exportar movimientos a Excel (.csv)</button></div></div>
  <div class="card"><h3>Seguridad</h3>
    <div class="btns"><button class="btn sec" id="lockBtn">🔒 Bloquear ahora</button><button class="btn sec" id="pinBtn">Cambiar PIN</button><button class="btn sec" id="snapBtn">Puntos de restauración</button><button class="btn sec" id="diagBtn">Diagnóstico</button><button class="btn danger" id="reset">Borrar todo</button></div>
    <p class="note">Se bloquea sola si sales de la app más de 1 minuto. Versión ${VERSION}.</p></div>`}

function vPatri(){
  const T=totales(),cur=ymNow();
  const months=[...new Set([...Object.keys(S.deuda.plan),...[0,1,2,3,4,5].map(k=>ymAdd(cur,k))])].sort();
  const planSum=sum(months,m=>S.deuda.plan[m]);
  const pr=S.prestamos.map(p=>{const d=devuelto(p),q=Math.max(p.monto-d,0);return `<div class="row" data-pre="${esc(p.id)}"><div class="l"><b>${esc(p.persona)}</b><small>Prestado ${fmt(p.monto)} · devolvió ${fmt(d)}</small></div><span class="tag ${q?'warn':'good'}">${q?'Debe '+fmt(q):'Pagado'}</span></div>`}).join('');
  const ac=S.activos.map(a=>`<div class="row" data-act="${esc(a.id)}"><div class="l"><b>${esc(a.nombre)}</b>${a.nota?`<small>${esc(a.nota)}</small>`:''}</div><div class="amt">${fmt(a.valor)}</div></div>`).join('');
  return `<div class="card hero"><h3>Patrimonio neto</h3><div class="big">${fmt(T.neto)}</div><p class="muted" style="margin:4px 0 0">Lo que tienes − lo que debes</p></div>
  <div class="card"><h3>Lo que tengo y lo que debo</h3>
    <div class="row"><span>🏦 Bancos y efectivo</span><span class="amt">${fmt(T.disp)}</span></div>
    <div class="row"><span>🐷 Ahorro</span><span class="amt">${fmt(T.aho)}</span></div>
    <div class="row"><span>🤝 Me deben</span><span class="amt">${fmt(T.cob)}</span></div>
    <div class="row"><span>🏍️ Activos fijos</span><span class="amt">${fmt(T.act)}</span></div>
    <div class="row"><b>Total lo que tengo</b><b class="amt">${fmt(T.tengo)}</b></div>
    <div class="row"><span>📉 Deudas</span><span class="amt neg">−${fmt(T.deu)}</span></div></div>
  <div class="card"><h3>Deuda <button class="link" id="editDeuda">Editar plan</button></h3>
    <div class="row"><div class="l"><b>${fmt(T.deu)} pendiente</b><small>Deuda total ${fmt(S.deuda.total)} · pagado ${fmt(deudaPagada())}</small></div></div>
    ${pctBar(deudaPagada(),S.deuda.total,'good')}
    ${months.filter(m=>S.deuda.plan[m]).map(m=>{const r=realCat(movsMes(m),'Abono deuda'),b=+S.deuda.plan[m];return `<div class="row"><div class="l"><b style="text-transform:capitalize">${ymName(m)}</b><small>Abonado ${fmt(r)}</small></div><span class="tag ${r>=b?'good':'neu'}">Plan ${fmt(b)}</span></div>`}).join('')}
    <p class="note">${planSum>=S.deuda.total?'✔ Tu plan cubre toda la deuda.':'⚠️ Al plan le faltan '+fmt(S.deuda.total-planSum)+' por asignar.'} Los abonos se registran como salida con la categoría <b>Abono deuda</b>.</p></div>
  <div class="card"><h3>Plata que presté <button class="link" id="addPre">+ Prestar</button></h3>${pr||'<div class="empty">No le has prestado plata a nadie.</div>'}
    <p class="note">Al prestar se descuenta de la cuenta que elijas. Toca un préstamo para registrar lo que te devuelvan.</p></div>
  <div class="card"><h3>Activos fijos <button class="link" id="addAct">+ Agregar</button></h3>${ac||'<div class="empty">Agrega cosas de valor: moto, computador, celular…</div>'}
    <p class="note">Usa lo que te pagarían si lo vendieras hoy.</p></div>`}

function bindView(){
  const v=$('#view');
  v.querySelectorAll('[data-mov]').forEach(r=>r.onclick=()=>openMov(S.movs.find(m=>m.id===r.dataset.mov)));
  v.querySelectorAll('[data-cta]').forEach(r=>r.onclick=()=>openCta(cta(r.dataset.cta)));
  v.querySelectorAll('[data-pre]').forEach(r=>r.onclick=()=>openPre(S.prestamos.find(p=>p.id===r.dataset.pre)));
  v.querySelectorAll('[data-act]').forEach(r=>r.onclick=()=>openAct(S.activos.find(a=>a.id===r.dataset.act)));
  v.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>goTab(b.dataset.go));
  v.querySelectorAll('[data-f]').forEach(b=>b.onclick=()=>{filtro=b.dataset.f;render()});
  const on=(id,f)=>{const e=document.getElementById(id);if(e)e.onclick=f};
  on('editPres',openPres);on('addCta',()=>openCta());on('editDeuda',openDeuda);on('addPre',()=>openPre());on('addAct',()=>openAct());
  on('exp',exportar);on('imp',()=>pickFile(f=>restoreFlow(f,false)));on('csv',exportCSV);
  on('lockBtn',lockNow);on('pinBtn',openPin);on('snapBtn',openSnaps);on('diagBtn',openDiag);
  on('reset',async()=>{if(!confirm('¿Seguro? Se borrarán TODOS tus datos de este iPhone. Haz una copia antes.'))return;
    if(!confirm('Última confirmación: ¿borrar todo?'))return;await wipeAll();setupFlow()});
}

/* ================= hoja inferior ================= */
function sheet(html,bind){$('#sb').innerHTML=html;$('#sheet').classList.remove('hidden');$('#sheet .panel').scrollTop=0;
  $('#sb').querySelectorAll('input.money').forEach(i=>{i.addEventListener('input',()=>{const n=num(i.value);i.value=n?n.toLocaleString('es-CO'):''})});
  try{bind&&bind($('#sb'))}catch(e){logErr(e,'sheet');toast('Algo falló al abrir el formulario')}}
function closeSheet(){$('#sheet').classList.add('hidden');render()}
/* evita doble toque y atrapa errores en botones de guardar */
function guard(btn,fn){btn.onclick=async()=>{if(btn.disabled)return;btn.disabled=true;
  try{await fn()}catch(e){logErr(e,'accion');toast('Algo falló, intenta de nuevo')}finally{btn.disabled=false}}}
const opts=(arr,sel)=>arr.map(([v,t])=>`<option value="${esc(v)}" ${v===sel?'selected':''}>${esc(t)}</option>`).join('');
const ctaOpts=sel=>opts(S.cuentas.map(c=>[c.id,`${ICO_CTA[c.tipo]} ${c.nombre}`]),sel);
const mval=n=>n?(+n).toLocaleString('es-CO'):'';

function openMov(m){
  if(!S.cuentas.length)return toast('Primero crea una cuenta');
  const ed=!!m;m=m||{tipo:'salida',fecha:today(),cuenta:S.cuentas[0].id,categoria:'Salidas y comida'};
  const linked=!!m.prestamoId;
  sheet(`<h2>${ed?'Editar':'Nuevo'} movimiento</h2>
    <div class="seg" id="tp">${[['salida','Salida'],['entrada','Entrada'],['transferencia','Transferencia']].map(([k,t])=>`<button type="button" data-k="${k}" class="${m.tipo===k?'on':''}" ${linked?'disabled':''}>${t}</button>`).join('')}</div>
    <label for="mm">Monto</label><input class="money" id="mm" inputmode="numeric" autocomplete="off" placeholder="$0" value="${mval(m.monto)}">
    <div id="catW"><label for="mc">Categoría</label><select id="mc"></select></div>
    <label id="cl" for="mcta">Cuenta</label><select id="mcta">${ctaOpts(m.cuenta)}</select>
    <div id="dW"><label for="mdst">Hacia la cuenta</label><select id="mdst">${ctaOpts(m.destino||(S.cuentas.find(c=>c.id!==m.cuenta)||{}).id)}</select></div>
    <label for="mf">Fecha</label><input type="date" id="mf" value="${m.fecha}">
    <label for="mn">Nota (opcional)</label><input id="mn" maxlength="120" value="${esc(m.nota||'')}" placeholder="Ej: almuerzo con amigos">
    ${linked?'<p class="note">Este movimiento está ligado a un préstamo.</p>':''}
    <div class="btns"><button class="btn" id="ok">Guardar</button>${ed?'<button class="btn danger" id="del">Eliminar</button>':''}</div>`,
  b=>{let tipo=m.tipo;
    const upd=()=>{b.querySelectorAll('#tp button').forEach(x=>x.classList.toggle('on',x.dataset.k===tipo));
      const cats=(tipo==='entrada'?CAT_IN:CAT_OUT).filter(c=>linked||(c!=='Préstamo'&&c!=='Cobro préstamo'));
      const cur=b.querySelector('#mc').value||m.categoria;
      b.querySelector('#mc').innerHTML=opts(cats.map(c=>[c,`${ICON[c]} ${c}`]),cats.includes(cur)?cur:cats[0]);
      b.querySelector('#catW').style.display=tipo==='transferencia'?'none':'';b.querySelector('#dW').style.display=tipo==='transferencia'?'':'none';
      b.querySelector('#cl').textContent=tipo==='transferencia'?'Desde la cuenta':tipo==='entrada'?'Entra a la cuenta':'Sale de la cuenta'};
    b.querySelectorAll('#tp button').forEach(x=>x.onclick=()=>{tipo=x.dataset.k;upd()});upd();
    guard(b.querySelector('#ok'),async()=>{const monto=num(b.querySelector('#mm').value);if(!monto)return toast('Escribe el monto');
      const n={id:m.id||uid(),tipo,monto,fecha:b.querySelector('#mf').value||today(),cuenta:b.querySelector('#mcta').value,nota:b.querySelector('#mn').value.trim().slice(0,120)};
      if(m.prestamoId)n.prestamoId=m.prestamoId;
      if(tipo==='transferencia'){n.destino=b.querySelector('#mdst').value;if(n.destino===n.cuenta)return toast('Elige dos cuentas distintas')}else n.categoria=b.querySelector('#mc').value;
      if(ed){const i=S.movs.indexOf(m);if(i<0)return toast('Este movimiento ya no existe');S.movs[i]=n}else S.movs.push(n);
      if(m.prestamoId&&m.categoria==='Préstamo'){const p=S.prestamos.find(p=>p.id===m.prestamoId);if(p)p.monto=monto}
      await save();closeSheet();toast(ed?'Actualizado':'Guardado ✔')});
    const d=b.querySelector('#del');if(d)guard(d,async()=>{if(!confirm('¿Eliminar este movimiento?'))return;S.movs=S.movs.filter(x=>x!==m);await save();closeSheet();toast('Eliminado')});
    if(!ed)setTimeout(()=>b.querySelector('#mm').focus(),250)})}

function openCta(c){const ed=!!c;c=c||{tipo:'banco',saldoInicial:0,nombre:''};
  const usada=ed&&S.movs.some(m=>m.cuenta===c.id||m.destino===c.id);
  sheet(`<h2>${ed?'Editar':'Nueva'} cuenta</h2>
    <label for="cn">Nombre</label><input id="cn" maxlength="40" value="${esc(c.nombre)}" placeholder="Ej: Bancolombia, Nequi, Efectivo">
    <label for="ct">Tipo</label><select id="ct">${opts(Object.entries(TIPO_CTA),c.tipo)}</select>
    <label for="cs">Saldo inicial (lo que tenía al empezar a usar la app)</label><input class="money" id="cs" inputmode="numeric" value="${mval(c.saldoInicial)}" placeholder="$0">
    <p class="note">Las cuentas de tipo <b>Ahorro</b> cuentan para tu meta de ahorro del presupuesto.</p>
    <div class="btns"><button class="btn" id="ok">Guardar</button>${ed?`<button class="btn danger" id="del">${usada?'No se puede eliminar (tiene movimientos)':'Eliminar cuenta'}</button>`:''}</div>`,
  b=>{guard(b.querySelector('#ok'),async()=>{const nombre=b.querySelector('#cn').value.trim().slice(0,40);if(!nombre)return toast('Ponle un nombre');
      const n={id:c.id||uid(),nombre,tipo:b.querySelector('#ct').value,saldoInicial:num(b.querySelector('#cs').value)};
      if(ed)Object.assign(c,n);else S.cuentas.push(n);await save();closeSheet();toast('Guardado ✔')});
    const d=b.querySelector('#del');if(d)guard(d,async()=>{if(usada)return toast('Primero mueve o borra sus movimientos');
      if(S.cuentas.length<=1)return toast('Debe quedar al menos una cuenta');
      if(!confirm('¿Eliminar esta cuenta?'))return;S.cuentas=S.cuentas.filter(x=>x!==c);await save();closeSheet()})})}

function openPres(){const p=S.presupuesto;
  sheet(`<h2>Presupuesto mensual</h2>
    <label for="pi">💼 Ingreso mensual</label><input class="money" id="pi" inputmode="numeric" value="${mval(p.ingreso)}">
    ${PRES_CATS.map(f=>`<label>${ICON[f]} ${f}${f==='Suscripciones'?' (tope)':''}</label><input class="money" data-c="${esc(f)}" inputmode="numeric" value="${mval(p.cats[f])}" placeholder="$0">`).join('')}
    <p class="note">El <b>Abono deuda</b> sale del plan de la deuda (Patrimonio) y <b>Salidas y comida</b> se calcula sola con lo que sobra.</p>
    <div class="btns"><button class="btn" id="ok">Guardar</button></div>`,
  b=>{guard(b.querySelector('#ok'),async()=>{p.ingreso=num(b.querySelector('#pi').value);b.querySelectorAll('[data-c]').forEach(i=>p.cats[i.dataset.c]=num(i.value));await save();closeSheet();toast('Presupuesto guardado')})})}

function openDeuda(){const cur=ymNow();const months=[...new Set([...Object.keys(S.deuda.plan),...Array.from({length:8},(_,k)=>ymAdd(cur,k))])].sort();
  sheet(`<h2>Plan de la deuda</h2>
    <label for="dt">Deuda total</label><input class="money" id="dt" inputmode="numeric" value="${mval(S.deuda.total)}">
    <p class="note">Escribe cuánto planeas abonar cada mes. Ese valor aparece en tu presupuesto de ese mes.</p>
    ${months.map(m=>`<label style="text-transform:capitalize">${ymName(m)}</label><input class="money" data-m="${m}" inputmode="numeric" value="${mval(S.deuda.plan[m])}" placeholder="$0">`).join('')}
    <div class="btns"><button class="btn" id="ok">Guardar</button></div>`,
  b=>{guard(b.querySelector('#ok'),async()=>{S.deuda.total=num(b.querySelector('#dt').value);
      b.querySelectorAll('[data-m]').forEach(i=>{const v=num(i.value);if(v)S.deuda.plan[i.dataset.m]=v;else delete S.deuda.plan[i.dataset.m]});await save();closeSheet();toast('Plan guardado')})})}

function openPre(p){
  if(!p){sheet(`<h2>Prestar plata</h2>
      <label for="pp">¿A quién?</label><input id="pp" maxlength="60" placeholder="Nombre">
      <label for="pm">Monto</label><input class="money" id="pm" inputmode="numeric" placeholder="$0">
      <label for="pc">Sale de la cuenta</label><select id="pc">${ctaOpts(S.cuentas[0]&&S.cuentas[0].id)}</select>
      <label for="pf">Fecha</label><input type="date" id="pf" value="${today()}">
      <div class="btns"><button class="btn" id="ok">Guardar préstamo</button></div>`,
    b=>{guard(b.querySelector('#ok'),async()=>{const persona=b.querySelector('#pp').value.trim().slice(0,60),monto=num(b.querySelector('#pm').value);
      if(!persona||!monto)return toast('Falta el nombre o el monto');const id=uid(),fecha=b.querySelector('#pf').value||today();
      S.prestamos.push({id,persona,monto,fecha});S.movs.push({id:uid(),tipo:'salida',categoria:'Préstamo',monto,fecha,cuenta:b.querySelector('#pc').value,nota:'Préstamo a '+persona,prestamoId:id});
      await save();closeSheet();toast('Préstamo guardado')})});return}
  const d=devuelto(p),q=Math.max(p.monto-d,0);
  sheet(`<h2>${esc(p.persona)}</h2>
    <div class="row"><span>Le prestaste</span><b class="amt">${fmt(p.monto)}</b></div>
    <div class="row"><span>Te ha devuelto</span><b class="amt pos">${fmt(d)}</b></div>
    <div class="row"><span>Te debe</span><b class="amt">${fmt(q)}</b></div>
    ${q?`<label for="rm">Registrar pago recibido</label><input class="money" id="rm" inputmode="numeric" value="${mval(q)}">
    <label for="rc">Entra a la cuenta</label><select id="rc">${ctaOpts(S.cuentas[0]&&S.cuentas[0].id)}</select>
    <label for="rf">Fecha</label><input type="date" id="rf" value="${today()}">`:''}
    <div class="btns">${q?'<button class="btn" id="ok">Registrar pago</button>':''}<button class="btn danger" id="del">Eliminar préstamo</button></div>`,
  b=>{const ok=b.querySelector('#ok');if(ok)guard(ok,async()=>{const monto=num(b.querySelector('#rm').value);if(!monto)return toast('Escribe el monto');
      S.movs.push({id:uid(),tipo:'entrada',categoria:'Cobro préstamo',monto,fecha:b.querySelector('#rf').value||today(),cuenta:b.querySelector('#rc').value,nota:'Pago de '+p.persona,prestamoId:p.id});await save();closeSheet();toast('Pago registrado')});
    guard(b.querySelector('#del'),async()=>{if(!confirm('¿Eliminar el préstamo y sus movimientos?'))return;S.prestamos=S.prestamos.filter(x=>x!==p);S.movs=S.movs.filter(m=>m.prestamoId!==p.id);await save();closeSheet()})})}

function openAct(a){const ed=!!a;a=a||{nombre:'',valor:0,nota:''};
  sheet(`<h2>${ed?'Editar':'Nuevo'} activo</h2>
    <label for="an">Nombre</label><input id="an" maxlength="60" value="${esc(a.nombre)}" placeholder="Ej: Moto, Computador">
    <label for="av">Valor estimado hoy</label><input class="money" id="av" inputmode="numeric" value="${mval(a.valor)}" placeholder="$0">
    <label for="ao">Nota (opcional)</label><input id="ao" maxlength="120" value="${esc(a.nota||'')}">
    <div class="btns"><button class="btn" id="ok">Guardar</button>${ed?'<button class="btn danger" id="del">Eliminar</button>':''}</div>`,
  b=>{guard(b.querySelector('#ok'),async()=>{const nombre=b.querySelector('#an').value.trim().slice(0,60);if(!nombre)return toast('Ponle un nombre');
      const n={id:a.id||uid(),nombre,valor:num(b.querySelector('#av').value),nota:b.querySelector('#ao').value.trim().slice(0,120)};
      if(ed)Object.assign(a,n);else S.activos.push(n);await save();closeSheet();toast('Guardado ✔')});
    const d=b.querySelector('#del');if(d)guard(d,async()=>{if(!confirm('¿Eliminar este activo?'))return;S.activos=S.activos.filter(x=>x!==a);await save();closeSheet()})})}

function openOnboarding(){
  sheet(`<h2>🔒 Listo, tus datos están cifrados</h2>
    <p class="note">Configura lo básico. Esto queda solo en este iPhone y lo puedes cambiar cuando quieras.</p>
    <label for="obI">💼 ¿Cuánto ganas al mes?</label><input class="money" id="obI" inputmode="numeric" placeholder="$0">
    <label for="obD">📉 ¿Cuánto debes en total? (0 si nada)</label><input class="money" id="obD" inputmode="numeric" placeholder="$0">
    <p class="note">Después ajusta tus gastos fijos en <b>Presupuesto → Editar</b>, el plan de abonos en <b>Patrimonio</b> y tus saldos en <b>Cuentas</b>.</p>
    <div class="btns"><button class="btn" id="ok">Empezar</button></div>`,
  b=>guard(b.querySelector('#ok'),async()=>{S.presupuesto.ingreso=num(b.querySelector('#obI').value);S.deuda.total=num(b.querySelector('#obD').value);
    await save();closeSheet();goTab('cuentas');toast('Ahora pon el saldo de tus cuentas',3000)}))}

/* ================= seguridad: PIN, puntos, diagnóstico ================= */
function openPin(){
  sheet(`<h2>Cambiar PIN</h2>
    <label for="p0">PIN actual</label><input id="p0" type="password" inputmode="numeric" maxlength="6" autocomplete="off">
    <label for="p1">PIN nuevo (6 dígitos)</label><input id="p1" type="password" inputmode="numeric" maxlength="6" autocomplete="off">
    <label for="p2">Confirma el PIN nuevo</label><input id="p2" type="password" inputmode="numeric" maxlength="6" autocomplete="off">
    <div class="btns"><button class="btn" id="ok">Cambiar PIN</button></div>`,
  b=>guard(b.querySelector('#ok'),async()=>{
    const p0=b.querySelector('#p0').value,p1=b.querySelector('#p1').value,p2=b.querySelector('#p2').value;
    if(!/^\d{6}$/.test(p1))return toast('El PIN nuevo debe tener 6 dígitos');
    if(p1!==p2)return toast('Los PIN nuevos no coinciden');
    if(WEAK.has(p1)||/^(\d)\1+$/.test(p1))return toast('Ese PIN es muy fácil de adivinar');
    const meta=await loadMeta();const k0=await deriveKey(p0,SALT,ITER);
    const probe=meta&&meta.check?meta.check:(await vaultCandidates())[0];try{await unseal(probe,k0)}catch(_){return toast('El PIN actual no es correcto')}
    toast('Cambiando PIN…',4000);
    await saveChain;
    const nsalt=b64(crypto.getRandomValues(new Uint8Array(16)));const nkey=await deriveKey(p1,nsalt,ITER_DEFAULT);
    const snaps=await snapList();const re=[];
    for(const s of snaps){try{re.push({t:s.t,label:s.label,blob:await seal(await unseal(s.blob,KEY),nkey,nsalt,ITER_DEFAULT)})}catch(_){}}
    const vault=await seal(S,nkey,nsalt,ITER_DEFAULT);const check=await seal({ok:true},nkey,nsalt,ITER_DEFAULT);
    await writeEverywhere('vault',vault);await writeEverywhere('meta',{salt:nsalt,iter:ITER_DEFAULT,check,created:Date.now()});
    await snapClear();for(const s of re)await snapPut(s);
    KEY=nkey;SALT=nsalt;ITER=ITER_DEFAULT;closeSheet();toast('🔒 PIN cambiado. Haz una copia nueva: las anteriores usan el PIN viejo.',5000)}))}

async function openSnaps(){
  const L=await snapList();
  sheet(`<h2>Puntos de restauración</h2>
    <p class="note">La app guarda una foto de tus datos cada día y antes de cambios grandes (restaurar o borrar). Se guardan las últimas ${MAX_SNAPS}.</p>
    ${L.length?L.map(s=>`<div class="row"><div class="l"><b>${new Date(s.t).toLocaleString('es-CO',{dateStyle:'medium',timeStyle:'short'})}</b><small>${esc(s.label)}</small></div><button class="link" data-t="${s.t}">Restaurar</button></div>`).join(''):'<div class="empty">Aún no hay puntos de restauración.</div>'}
    <div class="btns"><button class="btn sec" id="mk">Crear un punto ahora</button></div>`,
  b=>{guard(b.querySelector('#mk'),async()=>{await snapNow('Manual');openSnaps();toast('Punto creado')});
    b.querySelectorAll('[data-t]').forEach(x=>guard(x,async()=>{
      const s=L.find(z=>String(z.t)===x.dataset.t);if(!s)return;
      if(!confirm('¿Volver a como estaban tus datos en ese momento? Antes guardaremos un punto con lo que tienes ahora.'))return;
      let d;try{d=await unseal(s.blob,KEY)}catch(_){return toast('Ese punto no se puede abrir con el PIN actual')}
      await snapNow('Antes de restaurar');S=sanitize(d);await save();closeSheet();toast('Datos restaurados ✔')}))})}

function openDiag(){
  const L=lsGet('mf.log')||[];
  Promise.all([kvGet('vault'),snapList(),navigator.storage&&navigator.storage.persisted?navigator.storage.persisted():Promise.resolve(null)]).then(([v,sn,pers])=>{
    const lsv=!!lsGet('mf.vault');
    const info=`Versión ${VERSION}\nCopia principal (IndexedDB): ${v?'OK':'FALTA'}\nCopia espejo (localStorage): ${lsv?'OK':'FALTA'}\nPuntos de restauración: ${sn.length}\nAlmacenamiento persistente: ${pers===null?'desconocido':pers?'sí':'no'}\nModo app instalada: ${navigator.standalone||matchMedia('(display-mode: standalone)').matches?'sí':'no (ábrela desde el ícono)'}\nMovimientos: ${S.movs.length}\nErrores registrados: ${L.length}`;
    sheet(`<h2>Diagnóstico</h2><pre style="white-space:pre-wrap;font-size:13px;background:var(--bg);padding:12px;border-radius:12px">${esc(info)}</pre>
      ${L.length?`<label>Últimos errores</label><pre style="white-space:pre-wrap;font-size:11.5px;background:var(--bg);padding:12px;border-radius:12px;max-height:200px;overflow:auto">${esc(L.slice(-10).reverse().map(e=>e.t.slice(0,16)+' '+e.ctx+': '+e.msg).join('\n'))}</pre>`:''}
      <p class="note">Este informe no contiene montos ni nombres.</p>
      <div class="btns"><button class="btn sec" id="cp">Copiar informe</button>${L.length?'<button class="btn sec" id="clr">Limpiar errores</button>':''}</div>`,
    b=>{b.querySelector('#cp').onclick=()=>{const t=info+'\n'+L.map(e=>e.t+' '+e.ctx+': '+e.msg).join('\n');
        (navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(()=>toast('Copiado'),()=>toast('No se pudo copiar'))};
      const c=b.querySelector('#clr');if(c)c.onclick=()=>{try{localStorage.removeItem('mf.log')}catch(_){}openDiag()}})})}

/* ================= respaldo ================= */
let fileCb=null;
function pickFile(cb){fileCb=cb;$('#fileIn').value='';$('#fileIn').click()}
$('#fileIn').onchange=e=>{const f=e.target.files[0];if(f&&fileCb){if(f.size>20*1024*1024)return toast('Archivo demasiado grande');fileCb(f)}};
async function shareOrDownload(name,text,type){
  const blob=new Blob([text],{type});
  try{const file=new File([blob],name,{type});
    if(navigator.canShare&&navigator.canShare({files:[file]})){await navigator.share({files:[file],title:name});return true}}
  catch(e){if(e&&e.name==='AbortError')return false;logErr(e,'share')}
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name;document.body.appendChild(a);a.click();
  setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove()},1500);return true}
async function exportar(){
  try{await saveChain;const blob=await seal(S,KEY,SALT,ITER);
    const ok=await shareOrDownload(`misfinanzas-${today()}.json`,JSON.stringify(blob),'application/json');
    if(ok){S.ultimoRespaldo=Date.now();await save();render();toast('Copia cifrada exportada ✔')}}
  catch(e){logErr(e,'exportar');toast('No se pudo exportar')}}
function exportCSV(){
  if(!confirm('El archivo de Excel NO va cifrado: cualquiera que lo abra verá tus movimientos. ¿Continuar?'))return;
  const q=v=>{let s=String(v??'');if(/^[=+\-@\t\r]/.test(s))s="'"+s;return `"${s.replace(/"/g,'""')}"`};
  const lines=[['Fecha','Tipo','Categoría','Cuenta','Cuenta destino','Monto','Nota'].join(';')];
  [...S.movs].sort((a,b)=>a.fecha.localeCompare(b.fecha)).forEach(m=>lines.push([q(m.fecha),q(m.tipo),q(m.categoria||''),q(ctaName(m.cuenta)),q(m.destino?ctaName(m.destino):''),m.monto,q(m.nota||'')].join(';')));
  shareOrDownload(`movimientos-${today()}.csv`,'﻿'+lines.join('\n'),'text/csv')}

/* restaurar: firstTime=true desde la pantalla inicial (adopta el PIN de la copia) */
async function restoreFlow(file,firstTime){
  let raw;try{raw=JSON.parse(await file.text())}catch(_){return toast('Ese archivo no es una copia válida')}
  if(raw&&Array.isArray(raw.cuentas)&&Array.isArray(raw.movs)){ // copia antigua sin cifrar
    if(firstTime){try{lsSet('misfinanzas.v1',raw)}catch(_){}return setupFlow('Copia cargada. Ahora crea tu PIN.')}
    if(!confirm('Esto reemplaza tus datos actuales por los de la copia. ¿Continuar?'))return;
    await snapNow('Antes de restaurar');S=sanitize(raw);await save();render();return toast('Copia restaurada ✔')}
  if(!isBlob(raw))return toast('Ese archivo no es una copia válida');
  const back=()=>{if(firstTime)setupFlow();else enterApp()};
  showPad({title:'PIN de la copia',sub:'Escribe el PIN que tenías cuando hiciste esa copia.',extra:'<button class="link" id="cancelR">Cancelar</button>',
    onDone:async(pin,c)=>{c.busy(true);let key,data;
      try{key=await deriveKey(pin,raw.salt,raw.iter||ITER_DEFAULT);data=await unseal(raw,key)}catch(_){c.busy(false);return c.error('PIN incorrecto para esta copia')}
      if(firstTime){SALT=raw.salt;ITER=raw.iter||ITER_DEFAULT;KEY=key;
        await writeEverywhere('meta',{salt:SALT,iter:ITER,check:await seal({ok:true},KEY,SALT,ITER),created:Date.now()});
        S=sanitize(data);await save();enterApp();return toast('Copia restaurada ✔ Tu PIN es el de la copia.',4000)}
      if(!confirm('Esto reemplaza tus datos actuales por los de la copia. ¿Continuar?')){enterApp();return}
      await snapNow('Antes de restaurar');S=sanitize(data);await save();enterApp();toast('Copia restaurada ✔')}});
  $('#cancelR').onclick=back}

let tt;function toast(t,ms=1800){const e=$('#toast');e.textContent=t;e.classList.add('on');clearTimeout(tt);tt=setTimeout(()=>e.classList.remove('on'),ms)}

/* ================= arranque ================= */
document.getElementById('tabs').addEventListener('click',e=>{const b=e.target.closest('button');if(b)goTab(b.dataset.t)});
$('#fab').onclick=()=>openMov();
$('#sheet .bd').onclick=()=>$('#sheet').classList.add('hidden');

async function boot(){
  try{
    if(!window.crypto||!crypto.subtle){$('#lock').innerHTML='<div class="lockbox"><h2>No compatible</h2><p>Abre la app desde https (GitHub Pages) en Safari.</p></div>';return}
    if(navigator.storage&&navigator.storage.persist)navigator.storage.persist().catch(()=>{});
    let meta=await loadMeta();
    if(!meta){const v=(await vaultCandidates())[0];if(v)meta={salt:v.salt,iter:v.iter}}
    if(!meta){const s=(await snapList())[0];if(s)meta={salt:s.blob.salt,iter:s.blob.iter}}
    if(meta)lockFlow(meta);else setupFlow();
  }catch(e){logErr(e,'boot');
    $('#lock').innerHTML='<div class="lockbox"><h2>No se pudo iniciar</h2><p>Cierra la app y vuelve a abrirla. Tus datos no se han borrado.</p><button class="btn" id="rl" style="margin-top:16px">Reintentar</button></div>';
    $('#rl').onclick=()=>location.reload()}}

if('serviceWorker' in navigator&&location.protocol==='https:'||location.hostname==='localhost'||location.hostname==='127.0.0.1'){
  navigator.serviceWorker&&navigator.serviceWorker.register('sw.js').catch(e=>logErr(e,'sw'))}
window.__mf={get S(){return S},totales:()=>totales(),VERSION};
boot();
})();
