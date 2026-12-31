const express=require('express'),{Pool}=require('pg'),crypto=require('crypto'),fs=require('fs'),path=require('path'),{promisify}=require('util');
if(!process.env.DATABASE_URL){console.error('Falta DATABASE_URL');process.exit(1)}
const db=new Pool({connectionString:process.env.DATABASE_URL});db.on('error',e=>console.error(e.message));
const q=async(s,p)=>(await db.query(s,p)).rows;
const scrypt=promisify(crypto.scrypt),sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const prod=process.env.NODE_ENV==='production',DAYS=30,app=express();
app.set('trust proxy',1);app.disable('x-powered-by');app.use(express.json({limit:'4mb'}));
app.use((req,res,next)=>{const n=res.locals.nonce=crypto.randomBytes(16).toString('base64');res.set({'Content-Security-Policy':`default-src 'self'; script-src 'nonce-${n}'; img-src 'self' https: data: blob:; style-src 'nonce-${n}' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,'X-Content-Type-Options':'nosniff','Referrer-Policy':'strict-origin-when-cross-origin'});
 if(prod)res.set('Strict-Transport-Security','max-age=31536000');
 if(req.path.startsWith('/api'))res.set('Cache-Control','no-store');
 if(req.method!=='GET'&&req.method!=='HEAD'){const o=req.get('origin');let ok=req.get('x-zx')==='1';try{if(o&&new URL(o).host!==req.get('host'))ok=false}catch{ok=false}if(!ok)return res.status(403).json({error:'Solicitud rechazada'})}
 next()});
const fail=(res,msg,c=400)=>res.status(c).json({error:msg});
const hits=new Map(),guestHits=new Map(),visitHits=new Map();
function visitLimit(req,res,next){const now=Date.now(),key=req.ip;let h=visitHits.get(key);if(!h||now-h.start>=600000)visitHits.set(key,h={n:0,start:now});if(++h.n>20)return fail(res,'Demasiadas visitas desde esta conexión. Intenta más tarde.',429);next()}
function guestLimit(req,res,next){const now=Date.now(),key=req.ip;let h=guestHits.get(key);if(!h||now-h.start>=600000)guestHits.set(key,h={n:0,start:now});if(++h.n>3)return fail(res,'Has enviado demasiados mensajes. Intenta más tarde.',429);next()}
function limit(req,res,next){const now=Date.now();let h=hits.get(req.ip);if(!h||now>h.until)hits.set(req.ip,h={n:0,until:now+9e5});if(++h.n>8)return fail(res,'Demasiados intentos. Espera 15 minutos.',429);next()}
const token=req=>/(?:^|; )sid=([a-f0-9]{64})/.exec(req.headers.cookie||'')?.[1];
const cookie=(res,v,age)=>res.set('Set-Cookie',`sid=${v}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${prod?'; Secure':''}`);
async function start(res){const t=crypto.randomBytes(32).toString('hex');await q(`INSERT INTO sessions VALUES($1,now()+interval '${DAYS} days')`,[sha(t)]);cookie(res,t,DAYS*86400)}
async function session(req,res){const t=token(req);if(!t)return false;const r=await q(`UPDATE sessions SET expires=now()+interval '${DAYS} days' WHERE token=$1 AND expires>now() RETURNING 1`,[sha(t)]);if(r.length)cookie(res,t,DAYS*86400);return r.length>0}
const auth=async(req,res,next)=>await session(req,res)?next():fail(res,'Inicia sesión',401);
app.get('/health',async(req,res)=>{await q('SELECT 1');res.send('ok')});
app.get('/api/status',async(req,res)=>res.json({configured:(await q('SELECT 1 FROM admin')).length>0,auth:await session(req,res)}));
app.post('/api/setup',limit,async(req,res)=>{const{key='',username='',password='',confirm=''}=req.body||{},real=process.env.SETUP_KEY||'';
 if(real.length<16||!crypto.timingSafeEqual(Buffer.from(sha(String(key))),Buffer.from(sha(real))))return fail(res,'Clave de instalación no válida',403);
 if(String(username).trim().length<3||String(password).length<12||password!==confirm)return fail(res,'Usuario de 3+ caracteres y contraseña de 12+, iguales en ambos campos');
 const salt=crypto.randomBytes(16).toString('hex'),hash=salt+':'+(await scrypt(String(password),salt,64)).toString('hex');
 const r=await q('INSERT INTO admin VALUES(1,$1,$2) ON CONFLICT DO NOTHING RETURNING id',[String(username).trim(),hash]);
 if(!r.length)return fail(res,'La cuenta ya existe',409);await start(res);res.json({ok:true})});
app.post('/api/login',limit,async(req,res)=>{const{username='',password=''}=req.body||{},[a]=await q('SELECT * FROM admin');
 const[salt,h]=(a?.hash||'x:'+'0'.repeat(128)).split(':'),got=await scrypt(String(password).slice(0,200),salt,64);
 if(!crypto.timingSafeEqual(got,Buffer.from(h,'hex'))||a?.username!==String(username).trim())return fail(res,'Usuario o contraseña incorrectos',401);
 hits.delete(req.ip);await q('DELETE FROM sessions WHERE expires<now()');await start(res);res.json({ok:true})});
app.post('/api/logout',auth,async(req,res)=>{await q('DELETE FROM sessions WHERE token=$1',[sha(token(req))]);cookie(res,'',0);res.json({ok:true})});
app.post('/api/logout-all',auth,async(req,res)=>{await q('DELETE FROM sessions');cookie(res,'',0);res.json({ok:true})});
const settings=async()=>(await q('SELECT data FROM settings'))[0].data;
const all=()=>q('SELECT * FROM records ORDER BY position,id');
app.get('/api/public',async(req,res)=>{const rows=await all(),visible=rows.filter(r=>r.visible),cats=visible.filter(r=>r.kind==='category'),stored=await settings(),featuredRow=/^\d+$/.test(String(stored.featuredId||''))?rows.find(r=>r.kind==='item'&&String(r.id)===String(stored.featuredId)&&r.visible&&cats.some(c=>c.id===r.parent)):null;
 const events=visible.filter(r=>r.kind==='event').sort((a,b)=>b.data.date.localeCompare(a.data.date)).map(e=>new Date(e.data.date+'T00:00:00-06:00')>Date.now()?{sealed:true,date:e.data.date}:e.data);
 const news=visible.filter(r=>r.kind==='news').sort((a,b)=>String(b.data.date).localeCompare(String(a.data.date))||b.id-a.id).slice(0,10).map(r=>({id:r.id,...r.data}));
 const publicSettings={...stored};delete publicSettings.featuredId;if(featuredRow)publicSettings.featured={id:featuredRow.id,title:featuredRow.data.title,description:featuredRow.data.description||'',image:featuredRow.data.image||'',url:featuredRow.data.url||'',status:featuredRow.data.status||''};
 res.json({settings:publicSettings,events,news,categories:cats.map(c=>({id:c.id,...c.data,items:visible.filter(r=>r.kind==='item'&&r.parent===c.id).map(r=>r.data)}))})});
app.post('/api/visit',visitLimit,async(req,res)=>{const day=new Date().toISOString().slice(0,10);await q('INSERT INTO visits(day,count) VALUES($1::date,1) ON CONFLICT(day) DO UPDATE SET count=visits.count+1',[day]);res.json({ok:true})});
app.get('/api/admin/stats',auth,async(req,res)=>{const day=new Date().toISOString().slice(0,10);const [totals]=await q('SELECT coalesce(sum(count),0)::int AS total,coalesce(sum(count) FILTER (WHERE day=$1::date),0)::int AS today FROM visits',[day]);const from=new Date(day+'T00:00:00Z');from.setUTCDate(from.getUTCDate()-29);const rows=await q('SELECT day,count FROM visits WHERE day >= $1::date ORDER BY day',[from.toISOString().slice(0,10)]);const series=(days)=>{const byDay=new Map(rows.map(r=>[(r.day instanceof Date?r.day.toISOString():String(r.day)).slice(0,10),Number(r.count)]));const out=[];const end=new Date(day+'T00:00:00Z');for(let i=days-1;i>=0;i--){const d=new Date(end);d.setUTCDate(d.getUTCDate()-i);const key=d.toISOString().slice(0,10);out.push({day:key,count:byDay.get(key)||0})}return out};const [pending]=await q('SELECT count(*)::int AS count FROM guestbook WHERE approved=false');res.json({today:Number(totals.today)||0,total:Number(totals.total)||0,last7:series(7),last30:series(30),pendingGuestbook:Number(pending.count)||0})});
app.get('/api/guestbook',async(req,res)=>res.json(await q('SELECT id,name,message,created_at FROM guestbook WHERE approved=true ORDER BY created_at DESC,id DESC LIMIT 50')));
app.post('/api/guestbook',guestLimit,async(req,res)=>{const b=req.body||{};if(String(b.website||'').trim())return res.json({ok:true});const cleanText=x=>String(x||'').replace(/[\x00-\x1f\x7f-\x9f]/g,'').trim();const name=cleanText(b.name),message=cleanText(b.message);if(!name||name.length>40)return fail(res,'El nombre debe tener entre 1 y 40 caracteres');if(!message||message.length>500)return fail(res,'El mensaje debe tener entre 1 y 500 caracteres');const rows=await q('INSERT INTO guestbook(name,message,approved) VALUES($1,$2,false) RETURNING id,name,message,created_at',[name,message]);res.json({ok:true,entry:rows[0]})});
app.get('/api/admin/guestbook',auth,async(req,res)=>res.json(await q('SELECT * FROM guestbook ORDER BY created_at DESC,id DESC')));
app.post('/api/admin/guestbook/:id/approve',auth,async(req,res)=>{await q('UPDATE guestbook SET approved=true WHERE id=$1',[Number(req.params.id)||0]);res.json({ok:true})});
app.delete('/api/admin/guestbook/:id',auth,async(req,res)=>{await q('DELETE FROM guestbook WHERE id=$1',[Number(req.params.id)||0]);res.json({ok:true})});
app.get('/api/admin',auth,async(req,res)=>res.json({settings:await settings(),records:await all(),user:(await q('SELECT username FROM admin'))[0].username}));
const FIELDS=['title','description','icon','url','download','image','date','tag','status','body'];
const THEME_KEYS=['themeBg','themeSurface','themeBorder','themeText','themeMuted','themeAccent'];
const SET=['name','bio','phrase','activities','interests','skills','creative','goals','seoTitle','seoDescription','cover','favicon','nowText','featuredId',...THEME_KEYS];
const URLS=['url','download','image','cover','favicon'];
function clean(src={},keys){const o={};for(const k of keys){const raw=src[k];if(raw===undefined)continue;const v=String(raw).trim().slice(0,1000);if(THEME_KEYS.includes(k)&&v&&!/^#[0-9a-f]{6}$/i.test(v))throw Object.assign(Error('Color no válido en '+k+': usa el selector de color'),{status:400});if(v&&URLS.includes(k)&&!/^(https:\/\/|mailto:|tel:)[^\s]+$/i.test(v)&&!( ['image','cover','favicon'].includes(k) && /^\/api\/images\/[a-f0-9]{32}$/.test(v)))throw Object.assign(Error('Enlace no válido en '+k+': usa https://, mailto: o tel:'),{status:400});o[k]=v}return o}
const rgb=h=>[1,3,5].map(i=>parseInt(h.slice(i,i+2),16)/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4);
const contrast=(a,b)=>{const lum=h=>{const c=rgb(h);return .2126*c[0]+.7152*c[1]+.0722*c[2]};const x=lum(a),y=lum(b);return (Math.max(x,y)+.05)/(Math.min(x,y)+.05)};
const THEME_DEFAULTS={themeBg:'#0b0f12',themeSurface:'#121a1e',themeBorder:'#253239',themeText:'#e8f0ed',themeMuted:'#98a7a0',themeAccent:'#b6ff2e'};
function themeValues(s){const v={...THEME_DEFAULTS};for(const k of THEME_KEYS)if(typeof s?.[k]==='string'&&/^#[0-9a-f]{6}$/i.test(s[k]))v[k]=s[k];return v}
function validTheme(v){return contrast(v.themeText,v.themeBg)>=4.5&&contrast(v.themeText,v.themeSurface)>=4.5&&contrast(v.themeMuted,v.themeBg)>=4.5&&contrast(v.themeAccent,v.themeBg)>=3&&contrast(v.themeAccent,v.themeSurface)>=3}
function themeStyle(s){let v=themeValues(s);if(!validTheme(v))v=THEME_DEFAULTS;const onAccent=contrast('#000000',v.themeAccent)>=contrast('#ffffff',v.themeAccent)?'#000000':'#ffffff';return `:root{--bg:${v.themeBg};--s:${v.themeSurface};--l:${v.themeBorder};--t:${v.themeText};--m:${v.themeMuted};--g:${v.themeAccent};--on-g:${onAccent};color-scheme:dark}`}
async function record(body){const{kind,parent,visible}=body||{},data=clean(body?.data,FIELDS),rawTitle=String(body?.data?.title||'').trim(),rawBody=String(body?.data?.body||'').trim();
 if(!['category','item','event','news'].includes(kind)||!data.title)throw Object.assign(Error('El título es obligatorio'),{status:400});
 if(kind==='news'){data.title=rawTitle;data.body=rawBody;if(!rawTitle||rawTitle.length>120)throw Object.assign(Error('El título de la novedad es obligatorio y debe tener máximo 120 caracteres'),{status:400});if(!rawBody||rawBody.length>1000)throw Object.assign(Error('El texto de la novedad es obligatorio y debe tener máximo 1000 caracteres'),{status:400});if(body?.data?.date&& !/^\d{4}-\d\d-\d\d$/.test(body.data.date))throw Object.assign(Error('La fecha debe tener formato YYYY-MM-DD'),{status:400});data.date=body?.data?.date||new Date().toISOString().slice(0,10)}
 if((kind==='event'||kind==='news')&&!/^\d{4}-\d\d-\d\d$/.test(data.date))throw Object.assign(Error('La fecha es obligatoria'),{status:400});
 let p=null;if(kind==='item'){p=Number(parent)||0;if(!(await q("SELECT 1 FROM records WHERE id=$1 AND kind='category'",[p])).length)throw Object.assign(Error('Elige una categoría'),{status:400})}
 return[kind,p,data,visible!==false]}
app.post('/api/records',auth,async(req,res)=>{await q('INSERT INTO records(kind,parent,data,visible,position) VALUES($1,$2,$3,$4,(SELECT coalesce(max(position),0)+1 FROM records))',await record(req.body));res.json({ok:true})});
app.put('/api/records/:id',auth,async(req,res)=>{await q('UPDATE records SET parent=$2,data=$3,visible=$4 WHERE kind=$1 AND id=$5',[...await record(req.body),Number(req.params.id)||0]);res.json({ok:true})});
app.delete('/api/records/:id',auth,async(req,res)=>{await q('DELETE FROM records WHERE id=$1',[Number(req.params.id)||0]);res.json({ok:true})});
app.put('/api/reorder',auth,async(req,res)=>{const ids=(req.body?.ids||[]).map(Number).filter(Number.isInteger);await q('UPDATE records r SET position=x.n FROM unnest($1::int[]) WITH ORDINALITY x(id,n) WHERE r.id=x.id',[ids]);res.json({ok:true})});
app.put('/api/settings',auth,async(req,res)=>{const body=req.body||{};if(body.nowText!==undefined&&typeof body.nowText!=='string')return fail(res,'nowText debe ser texto');if(body.featuredId!==undefined&&(typeof body.featuredId!=='string'||(body.featuredId!==''&&!/^\d+$/.test(body.featuredId))))return fail(res,'featuredId debe ser un ID numérico o vacío');const patch=clean(body,SET);if(patch.nowText!==undefined)patch.nowText=patch.nowText.slice(0,200);if(Object.keys(patch).some(k=>THEME_KEYS.includes(k))&&!validTheme(themeValues({...((await settings())||{}),...patch})))return fail(res,'Los colores deben mantener contraste accesible: texto 4.5:1 y acento 3:1.');const cur=await settings()||{};await q('UPDATE settings SET data=$1::jsonb',[JSON.stringify({...cur,...patch})]);res.json({ok:true})});
app.post('/api/upload',auth,async(req,res)=>{const m=/^data:(image\/(?:jpeg|png));base64,([A-Za-z0-9+/=]+)$/.exec(String(req.body?.image||''));if(!m)return fail(res,'Imagen no válida');const buf=Buffer.from(m[2],'base64');if(!buf.length||buf.length>2*1024*1024)return fail(res,'La foto es demasiado grande (máx. 2 MB)');const jpg=buf.length>3&&buf[0]===255&&buf[1]===216&&buf[2]===255;const png=buf.length>8&&buf.subarray(0,8).equals(Buffer.from('89504e470d0a1a0a','hex'));if(!(m[1]==='image/jpeg'&&jpg||m[1]==='image/png'&&png))return fail(res,'El formato de la foto no es válido');const id=crypto.randomBytes(16).toString('hex');await q('INSERT INTO images(id,data,mime) VALUES($1,$2,$3)',[id,buf,m[1]]);res.json({url:'/api/images/'+id})});
app.get('/api/images/:id',async(req,res)=>{if(!/^[a-f0-9]{32}$/.test(req.params.id))return fail(res,'Imagen no encontrada',404);const r=await q('SELECT data,mime FROM images WHERE id=$1',[req.params.id]);if(!r.length)return fail(res,'Imagen no encontrada',404);res.set({'Content-Type':r[0].mime,'Cache-Control':'public, max-age=31536000, immutable'});res.send(r[0].data)});
const pub=path.join(__dirname,'public'),esc=s=>String(s||'').replace(/[&<>"']/g,c=>`&#${c.charCodeAt(0)};`);
app.get(['/','/admin'],async(req,res)=>{const s=await settings();if(req.path!=='/')res.set('X-Robots-Tag','noindex');
 res.send(fs.readFileSync(path.join(pub,'index.html'),'utf8').replace(/\{\{(\w+)\}\}/g,(m,k)=>k==='nonce'?res.locals.nonce:k==='themeStyle'?themeStyle(s):esc(k==='favicon'?s.favicon||'data:,':s[k])))});
app.use((e,req,res,next)=>{if(!e.status)console.error(e);fail(res,e.status?e.message:'Error del servidor',e.status||500)});
(async()=>{await q('CREATE TABLE IF NOT EXISTS migrations(name text PRIMARY KEY)');
 for(const f of fs.readdirSync(path.join(__dirname,'migrations')).sort()){if((await q('SELECT 1 FROM migrations WHERE name=$1',[f])).length)continue;
  const c=await db.connect();try{await c.query('BEGIN');await c.query(fs.readFileSync(path.join(__dirname,'migrations',f),'utf8'));await c.query('INSERT INTO migrations VALUES($1)',[f]);await c.query('COMMIT')}catch(e){await c.query('ROLLBACK');throw e}finally{c.release()}}
 app.listen(process.env.PORT||3000,()=>console.log('ZAYNX listo'))})().catch(e=>{console.error(e);process.exit(1)});
