'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const ROOT = __dirname;
const PUBLIC = path.join(ROOT, 'public');
const MEDIA = path.join(ROOT, 'private-media');
const PORT = Number(process.env.PORT || 3000);
const PASSWORD = process.env.ARCHIVE_PASSWORD || '';
const SECRET = process.env.SESSION_SECRET || '';
const MIME = {'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'application/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.jpg':'image/jpeg','.jpeg':'image/jpeg','.png':'image/png','.webp':'image/webp','.svg':'image/svg+xml'};
const attempts = new Map();
function safeEqual(a,b){ const aa=Buffer.from(String(a)); const bb=Buffer.from(String(b)); return aa.length===bb.length && crypto.timingSafeEqual(aa,bb); }
function sign(value){ return crypto.createHmac('sha256',SECRET).update(value).digest('base64url'); }
function makeToken(){ const payload=Buffer.from(JSON.stringify({exp:Date.now()+1000*60*60*12,nonce:crypto.randomBytes(12).toString('hex')})).toString('base64url'); return payload+'.'+sign(payload); }
function authenticated(req){
 const cookie=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('bana_session='));
 if(!cookie || !SECRET) return false;
 const token=decodeURIComponent(cookie.slice('bana_session='.length)); const parts=token.split('.'); if(parts.length!==2 || !safeEqual(sign(parts[0]),parts[1])) return false;
 try { return JSON.parse(Buffer.from(parts[0],'base64url').toString()).exp>Date.now(); } catch { return false; }
}
function send(res,status,body,type='text/plain; charset=utf-8',headers={}){ res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','X-Robots-Tag':'noindex, nofollow',...headers}); res.end(body); }
function sendFile(res,file){
 const ext=path.extname(file).toLowerCase();
 fs.readFile(file,(err,data)=>{ if(err) return send(res,404,'Not found'); res.writeHead(200,{'Content-Type':MIME[ext]||'application/octet-stream','Cache-Control':ext.match(/\.(jpg|jpeg|png|webp)$/)?'private, max-age=3600':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','X-Robots-Tag':'noindex, nofollow'}); res.end(data); });
}
function readBody(req){ return new Promise((resolve,reject)=>{ let data=''; req.on('data',c=>{data+=c; if(data.length>8192){reject(new Error('too large'));req.destroy();}}); req.on('end',()=>resolve(data)); req.on('error',reject); }); }
const server=http.createServer(async(req,res)=>{
 const url=new URL(req.url,'http://localhost');
 if(req.method==='GET' && url.pathname==='/health') return send(res,200,'ok');
 if(req.method==='GET' && url.pathname==='/login') return sendFile(res,path.join(PUBLIC,'login.html'));
 if(req.method==='POST' && url.pathname==='/api/login'){
  if(!PASSWORD || !SECRET) return send(res,503,JSON.stringify({error:'لم يتم إعداد كلمة المرور بعد. أضف ARCHIVE_PASSWORD في إعدادات Render.'}),'application/json; charset=utf-8');
  const ip=req.socket.remoteAddress||'unknown'; const rec=attempts.get(ip)||{count:0,until:0};
  if(rec.until>Date.now()) return send(res,429,JSON.stringify({error:'محاولات كثيرة. انتظر قليلًا ثم حاول مجددًا.'}),'application/json; charset=utf-8');
  let body; try{body=JSON.parse(await readBody(req));}catch{return send(res,400,JSON.stringify({error:'طلب غير صالح'}),'application/json; charset=utf-8');}
  if(!safeEqual(body.password||'',PASSWORD)){ rec.count++; if(rec.count>=6){rec.until=Date.now()+60000;rec.count=0;} attempts.set(ip,rec); return send(res,401,JSON.stringify({error:'كلمة المرور غير صحيحة'}),'application/json; charset=utf-8'); }
  attempts.delete(ip); const secure=(process.env.NODE_ENV==='production'||process.env.RENDER==='true'||req.headers['x-forwarded-proto']==='https')?' Secure;':'';
  return send(res,200,JSON.stringify({ok:true}),'application/json; charset=utf-8',{'Set-Cookie':`bana_session=${encodeURIComponent(makeToken())}; HttpOnly; Path=/; SameSite=Strict; Max-Age=43200;${secure}`});
 }
 if(req.method==='POST' && url.pathname==='/api/logout') return send(res,200,JSON.stringify({ok:true}),'application/json; charset=utf-8',{'Set-Cookie':'bana_session=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0'});
 if(!authenticated(req)){
  if(url.pathname.startsWith('/api/')) return send(res,401,JSON.stringify({error:'يلزم تسجيل الدخول'}),'application/json; charset=utf-8');
  return res.writeHead(302,{Location:'/login'}).end();
 }
 if(req.method==='GET' && url.pathname==='/api/manifest') return sendFile(res,path.join(ROOT,'manifest.json'));
 if(req.method==='GET' && url.pathname.startsWith('/media/')){
  const rel=decodeURIComponent(url.pathname.slice('/media/'.length)); const file=path.resolve(MEDIA,rel);
  if(!file.startsWith(MEDIA+path.sep)) return send(res,403,'Forbidden');
  return sendFile(res,file);
 }
 if(req.method==='GET'){
  const rel=url.pathname==='/'?'museum.html':url.pathname.replace(/^\//,'');
  const file=path.resolve(PUBLIC,rel);
  if(!file.startsWith(PUBLIC+path.sep) && file!==PUBLIC) return send(res,403,'Forbidden');
  if(fs.existsSync(file)&&fs.statSync(file).isFile()) return sendFile(res,file);
 }
 return send(res,404,'Not found');
});
server.listen(PORT,'0.0.0.0',()=>console.log(`BANA ARCHIVE listening on ${PORT}`));
