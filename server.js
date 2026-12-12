'use strict';
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto'),vm=require('vm');
const db=require('./db');
const PORT=+process.env.PORT||3000,PUB=path.join(__dirname,'public');
const now=()=>Date.now(),J=JSON.stringify;
/* ---------- util ---------- */
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
function hashPw(pw,salt){salt=salt||crypto.randomBytes(16).toString('hex');return{salt,hash:crypto.scryptSync(pw,salt,64,{N:16384}).toString('hex')}}
function checkPw(pw,u){const h=crypto.scryptSync(pw,u.salt,64,{N:16384});const b=Buffer.from(u.hash,'hex');return b.length===h.length&&crypto.timingSafeEqual(h,b)}
const NAME_RE=/^[A-Za-z0-9_]{3,16}$/;
const RES=new Set(['owner','admin']);
/* ---------- shared stats (data.js dijalankan di sandbox) ---------- */
let computeStats=null;
try{const code=fs.readFileSync(path.join(PUB,'js','data.js'),'utf8');const ctx=vm.createContext({});vm.runInContext(code+';this.__cs=computeStats;',ctx,{timeout:2000});computeStats=ctx.__cs}catch(e){console.warn('computeStats tidak termuat, pakai rumus cadangan:',e.message)}
function statsOf(P){try{if(computeStats){const s=computeStats(P);if(s&&s.hp>0)return s}}catch(e){}
 const lv=P.inf?9999:Math.max(1,Math.min(P.lv|0,9999));return{hp:60+lv*14,qi:30+lv*4,atk:Math.round(8+lv*2.2),def:Math.round(3+lv*1.2),spd:Math.round(10+lv*.6)}}
/* ---------- seed owner ---------- */
const OWNER_PW=process.env.OWNER_PASSWORD||'OWNER';
if(!db.prepare("SELECT 1 FROM users WHERE name='TANZX'").get()){const h=hashPw(OWNER_PW);
 db.prepare("INSERT INTO users(name,salt,hash,role,inf,must_change,created) VALUES('TANZX',?,?,'owner',1,1,?)").run(h.salt,h.hash,now());
 console.log('Akun Owner TANZX dibuat. Kata sandi awal =',process.env.OWNER_PASSWORD?'(dari env OWNER_PASSWORD)':'OWNER (WAJIB diganti saat login pertama)')}
if(!db.prepare("SELECT 1 FROM users WHERE name='YUDD'").get()){const h=hashPw(OWNER_PW);
 db.prepare("INSERT INTO users(name,salt,hash,role,inf,must_change,created) VALUES('YUDD',?,?,'admin',1,1,?)").run(h.salt,h.hash,now());console.log('Akun admin YUDD dibuat (sandi awal sama dengan Owner, wajib diganti).')}
/* ---------- http helpers ---------- */
function send(res,code,obj,extra){res.writeHead(code,Object.assign({'Content-Type':'application/json; charset=utf-8','Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'Authorization,Content-Type','Access-Control-Allow-Methods':'GET,POST,PUT,OPTIONS','X-Content-Type-Options':'nosniff','Cache-Control':'no-store'},extra||{}));res.end(J(obj))}
function body(req,max=3e6){return new Promise((ok,no)=>{let n=0,c=[];req.on('data',d=>{n+=d.length;if(n>max){no(Object.assign(new Error('terlalu besar'),{code:413}));req.destroy();return}c.push(d)});req.on('end',()=>{try{ok(c.length?JSON.parse(Buffer.concat(c).toString()):{})}catch(e){no(Object.assign(new Error('JSON rusak'),{code:400}))}});req.on('error',no)})}
const buckets=new Map();
function rate(key,max,ms){const t=now();let b=buckets.get(key);if(!b||t>b.r){b={n:0,r:t+ms};buckets.set(key,b)}return++b.n<=max}
setInterval(()=>{const t=now();for(const[k,b]of buckets)if(t>b.r)buckets.delete(k)},60000).unref();
function authUser(token){if(!token)return null;const s=db.prepare('SELECT * FROM sessions WHERE th=?').get(sha(token));if(!s||s.exp<now())return null;
 const u=db.prepare('SELECT * FROM users WHERE id=?').get(s.uid);if(!u)return null;if(u.banned_until>now())return null;return u}
const pub=u=>({id:u.id,name:u.name,role:u.role,inf:!!u.inf,mustChange:!!u.must_change,sect:u.sect_id,pvp:u.pvp,muted:u.muted_until>now()});
function mkSession(u,ip){const tok=crypto.randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions VALUES(?,?,?,?)').run(sha(tok),u.id,now()+30*864e5,ip||'');return tok}
const alog=(admin,action,target,detail)=>db.prepare('INSERT INTO admin_log(admin,action,target,detail,created) VALUES(?,?,?,?,?)').run(admin,action,String(target||''),String(detail||'').slice(0,300),now());
const byName=n=>db.prepare('SELECT * FROM users WHERE name=?').get(String(n||''));
const give=(uid,kind,payload,note)=>db.prepare('INSERT INTO inbox(uid,kind,payload,note,created) VALUES(?,?,?,?,?)').run(uid,kind,J(payload),String(note||'').slice(0,120),now());
module.exports={db,statsOf,give,authUser,pub,byName,alog,now,rate,RES};
const RT=require('./realtime');
const hooks={}; // diisi realtime
/* ---------- sanitasi save ---------- */
function sanitizeSave(u,P){
 if(!P||typeof P!=='object'||Array.isArray(P))throw Object.assign(new Error('save tidak valid'),{code:400});
 const prev=db.prepare('SELECT lv,coins FROM saves WHERE uid=?').get(u.id);
 if(!u.inf)P.inf=false;else P.inf=true;
 let lv=Math.floor(+P.lv)||1;lv=Math.max(1,Math.min(lv,9999));
 if(!u.inf&&u.role==='user'&&prev&&lv>prev.lv+40)lv=prev.lv+40; // batas lonjakan level per simpan
 if(!u.inf&&u.role==='user'&&!prev&&lv>60)lv=60;
 P.lv=lv;
 if(P.coins!==undefined){let c=+P.coins||0;if(!isFinite(c)||c<0)c=0;if(!u.inf){const cap=(prev?prev.coins:0)+2e6;if(c>cap&&u.role==='user')c=cap}P.coins=c}
 P.name=u.name;return P}
/* ---------- router ---------- */
const R={};
const route=(m,p,fn,opt)=>{R[m+' '+p]={fn,opt:opt||{}}};
route('POST','/api/register',async(q,res,ctx)=>{
 if(!rate('reg:'+ctx.ip,5,36e5))return send(res,429,{error:'Terlalu banyak pendaftaran, coba lagi nanti'});
 const{user,pass}=ctx.b;if(!NAME_RE.test(user||''))return send(res,400,{error:'Username 3-16 karakter: huruf, angka, _'});
 if(typeof pass!=='string'||pass.length<6||pass.length>64)return send(res,400,{error:'Kata sandi 6-64 karakter'});
 if(['tanzx','admin','owner','system','server'].includes(user.toLowerCase()))return send(res,400,{error:'Username dicadangkan'});
 if(byName(user))return send(res,409,{error:'Username sudah dipakai'});
 const h=hashPw(pass);const r=db.prepare("INSERT INTO users(name,salt,hash,created,last_login) VALUES(?,?,?,?,?)").run(user,h.salt,h.hash,now(),now());
 const u=db.prepare('SELECT * FROM users WHERE id=?').get(r.lastInsertRowid);send(res,200,{token:mkSession(u,ctx.ip),user:pub(u)})},{noauth:1});
route('POST','/api/login',async(q,res,ctx)=>{
 if(!rate('login:'+ctx.ip,20,6e5))return send(res,429,{error:'Terlalu banyak percobaan, tunggu beberapa menit'});
 const u=byName(ctx.b.user);const bad=()=>send(res,401,{error:'Username atau kata sandi salah'});
 if(!u||typeof ctx.b.pass!=='string'){crypto.scryptSync('x','y',64,{N:16384});return bad()}
 if(u.locked_until>now())return send(res,429,{error:'Akun dikunci sementara karena banyak salah sandi. Coba lagi dalam '+Math.ceil((u.locked_until-now())/6e4)+' menit'});
 if(!checkPw(ctx.b.pass,u)){const f=u.fails+1;db.prepare('UPDATE users SET fails=?,locked_until=? WHERE id=?').run(f>=5?0:f,f>=5?now()+15*6e4:0,u.id);return bad()}
 if(u.banned_until>now())return send(res,403,{error:'Akun diblokir'+(u.ban_reason?': '+u.ban_reason:'')+' sampai '+new Date(u.banned_until).toISOString().slice(0,16)});
 db.prepare('UPDATE users SET fails=0,locked_until=0,last_login=? WHERE id=?').run(now(),u.id);
 send(res,200,{token:mkSession(u,ctx.ip),user:pub(u)})},{noauth:1});
route('POST','/api/logout',async(q,res,ctx)=>{db.prepare('DELETE FROM sessions WHERE th=?').run(sha(ctx.token));send(res,200,{ok:1})});
route('POST','/api/password',async(q,res,ctx)=>{const{old,pass}=ctx.b,u=ctx.u;
 if(typeof pass!=='string'||pass.length<6||pass.length>64)return send(res,400,{error:'Kata sandi baru 6-64 karakter'});
 if(!checkPw(String(old||''),u))return send(res,403,{error:'Kata sandi lama salah'});
 if(pass===old)return send(res,400,{error:'Kata sandi baru harus berbeda'});
 const h=hashPw(pass);db.prepare('UPDATE users SET salt=?,hash=?,must_change=0 WHERE id=?').run(h.salt,h.hash,u.id);
 db.prepare('DELETE FROM sessions WHERE uid=? AND th<>?').run(u.id,sha(ctx.token));send(res,200,{ok:1})},{allowMust:1});
route('GET','/api/me',async(q,res,ctx)=>{const sv=db.prepare('SELECT coins FROM saves WHERE uid=?').get(ctx.u.id);send(res,200,{user:pub(ctx.u),coins:sv?sv.coins:0})},{allowMust:1});
route('GET','/api/save',async(q,res,ctx)=>{const s=db.prepare('SELECT data,updated FROM saves WHERE uid=?').get(ctx.u.id);send(res,200,{save:s?JSON.parse(s.data):null,updated:s?s.updated:0})});
route('PUT','/api/save',async(q,res,ctx)=>{
 if(!rate('save:'+ctx.u.id,30,6e4))return send(res,429,{error:'Simpan terlalu sering'});
 const P=sanitizeSave(ctx.u,ctx.b.save);const st=statsOf(P);const power=Math.round(st.atk*3+st.def*2+st.hp/5+st.spd);
 const data=J(P);if(data.length>2.5e6)return send(res,413,{error:'Save terlalu besar'});
 db.prepare('INSERT INTO saves(uid,data,lv,realm,coins,power,updated) VALUES(?,?,?,?,?,?,?) ON CONFLICT(uid) DO UPDATE SET data=excluded.data,lv=excluded.lv,realm=excluded.realm,coins=excluded.coins,power=excluded.power,updated=excluded.updated')
  .run(ctx.u.id,data,P.lv,P.realm|0,P.coins||0,power,now());send(res,200,{ok:1,lv:P.lv,power})});
route('GET','/api/leaderboard',async(q,res,ctx)=>{
 const t=ctx.qs.get('type')||'level';const col={level:'s.lv',power:'s.power',wealth:'s.coins',realm:'s.realm',pvp:'u.pvp',kills:'u.kills'}[t];if(!col)return send(res,400,{error:'type tidak dikenal'});
 const rows=db.prepare(`SELECT u.name,u.inf,u.pvp,u.kills,u.sect_id,s.lv,s.realm,s.coins,s.power,(SELECT name FROM sects WHERE id=u.sect_id) sect FROM users u JOIN saves s ON s.uid=u.id WHERE u.banned_until<? ORDER BY ${t==='level'?'u.inf DESC,':''}${col} DESC LIMIT 50`).all(now());
 send(res,200,{type:t,rows:rows.map((r,i)=>({rank:i+1,name:r.name,inf:!!r.inf,lv:r.inf?'∞':r.lv,realm:r.realm,coins:Math.floor(r.coins),power:r.power,pvp:r.pvp,kills:r.kills,sect:r.sect}))})});
/* inbox */
route('GET','/api/inbox',async(q,res,ctx)=>send(res,200,{items:db.prepare('SELECT id,kind,payload,note,created FROM inbox WHERE uid=? AND claimed=0 ORDER BY id LIMIT 100').all(ctx.u.id).map(r=>({...r,payload:JSON.parse(r.payload)}))}));
route('POST','/api/inbox/claim',async(q,res,ctx)=>{const r=db.prepare('UPDATE inbox SET claimed=1 WHERE id=? AND uid=? AND claimed=0').run(+ctx.b.id|0,ctx.u.id);
 if(!r.changes)return send(res,404,{error:'Tidak ada / sudah diambil'});const row=db.prepare('SELECT kind,payload FROM inbox WHERE id=?').get(+ctx.b.id);send(res,200,{kind:row.kind,payload:JSON.parse(row.payload)})});
/* teman */
route('GET','/api/friends',async(q,res,ctx)=>{const id=ctx.u.id;
 const rows=db.prepare("SELECT f.a,f.b,f.status,ua.name an,ub.name bn FROM friends f JOIN users ua ON ua.id=f.a JOIN users ub ON ub.id=f.b WHERE f.a=? OR f.b=?").all(id,id);
 const out={friends:[],incoming:[],outgoing:[]};for(const r of rows){const other=r.a===id?r.bn:r.an;
  if(r.status==='ok')out.friends.push({name:other,online:RT.isOnline(other)});else if(r.b===id)out.incoming.push({name:other});else out.outgoing.push({name:other})}
 send(res,200,out)});
route('POST','/api/friends/add',async(q,res,ctx)=>{const t=byName(ctx.b.user);if(!t||t.id===ctx.u.id)return send(res,404,{error:'Pemain tidak ditemukan'});
 const ex=db.prepare('SELECT * FROM friends WHERE (a=? AND b=?) OR (a=? AND b=?)').get(ctx.u.id,t.id,t.id,ctx.u.id);
 if(ex&&ex.status==='ok')return send(res,409,{error:'Sudah berteman'});
 if(ex&&ex.a===t.id){db.prepare("UPDATE friends SET status='ok' WHERE a=? AND b=?").run(t.id,ctx.u.id);RT.notify(t.name,{t:'friend',msg:ctx.u.name+' menerima pertemananmu'});return send(res,200,{ok:1,accepted:1})}
 if(ex)return send(res,409,{error:'Permintaan sudah dikirim'});
 db.prepare("INSERT INTO friends VALUES(?,?,'pending')").run(ctx.u.id,t.id);RT.notify(t.name,{t:'friend',msg:ctx.u.name+' mengajak berteman'});send(res,200,{ok:1})});
route('POST','/api/friends/remove',async(q,res,ctx)=>{const t=byName(ctx.b.user);if(!t)return send(res,404,{error:'Tidak ditemukan'});
 db.prepare('DELETE FROM friends WHERE (a=? AND b=?) OR (a=? AND b=?)').run(ctx.u.id,t.id,t.id,ctx.u.id);send(res,200,{ok:1})});
/* laporan */
route('POST','/api/report',async(q,res,ctx)=>{if(!rate('rep:'+ctx.u.id,5,36e5))return send(res,429,{error:'Terlalu banyak laporan'});
 const t=byName(ctx.b.user);if(!t||t.id===ctx.u.id)return send(res,404,{error:'Pemain tidak ditemukan'});const why=String(ctx.b.reason||'').trim().slice(0,300);if(why.length<3)return send(res,400,{error:'Tulis alasan laporan'});
 db.prepare('INSERT INTO reports(reporter,target,reason,created) VALUES(?,?,?,?)').run(ctx.u.id,t.id,why,now());send(res,200,{ok:1})});
require('./game')(route,send,{db,rate,byName,give,now,RT,statsOf});
require('./admin')(route,send,{db,rate,byName,give,now,RT,alog,hashPw,pub});
/* ---------- server ---------- */
const MIME={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.json':'application/json','.svg':'image/svg+xml','.png':'image/png','.ico':'image/x-icon'};
const server=http.createServer(async(req,res)=>{
 try{const url=new URL(req.url,'http://x');const ip=(req.socket.remoteAddress||'').replace('::ffff:','');
  if(req.method==='OPTIONS'){res.writeHead(204,{'Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'Authorization,Content-Type','Access-Control-Allow-Methods':'GET,POST,PUT,OPTIONS'});return res.end()}
  if(url.pathname==='/api/health')return send(res,200,{ok:1,name:'TNZX HERO WORLD',time:now()});
  if(url.pathname.startsWith('/api/')){const r=R[req.method+' '+url.pathname];if(!r)return send(res,404,{error:'Endpoint tidak ada'});
   if(!rate('ip:'+ip,300,6e4))return send(res,429,{error:'Terlalu banyak permintaan'});
   const ctx={ip,qs:url.searchParams,b:{},token:(req.headers.authorization||'').replace(/^Bearer /,'')};
   if(req.method!=='GET')ctx.b=await body(req);
   if(!r.opt.noauth){const u=authUser(ctx.token);if(!u)return send(res,401,{error:'Sesi berakhir, silakan masuk lagi'});ctx.u=u;
    if(u.must_change&&!r.opt.allowMust)return send(res,403,{error:'Ganti kata sandi awal dulu',mustChange:1})}
   return await r.fn(req,res,ctx)}
  // statis
  let p=decodeURIComponent(url.pathname);if(p==='/')p='/index.html';const f=path.normalize(path.join(PUB,p));
  if(!f.startsWith(PUB+path.sep)||!fs.existsSync(f)||!fs.statSync(f).isFile()){res.writeHead(404);return res.end('404')}
  res.writeHead(200,{'Content-Type':MIME[path.extname(f)]||'application/octet-stream','X-Content-Type-Options':'nosniff','Cache-Control':'no-cache'});fs.createReadStream(f).pipe(res)
 }catch(e){console.error(e);if(!res.headersSent)send(res,e.code&&e.code<500?e.code:500,{error:e.code&&e.code<500?e.message:'Kesalahan server'})}});
RT.attach(server);
if(require.main===module)server.listen(PORT,()=>console.log('TNZX server siap di http://localhost:'+PORT));
module.exports.server=server;
