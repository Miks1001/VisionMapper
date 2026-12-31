import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';

const root=path.dirname(fileURLToPath(import.meta.url));
if(fs.existsSync(path.join(root,'.env')))process.loadEnvFile(path.join(root,'.env'));
const url=(process.env.SUPABASE_URL||'').replace(/\/+$/,'');
const publishable=process.env.SUPABASE_PUBLISHABLE_KEY||process.env.SUPABASE_ANON_KEY||'';
const secret=process.env.SUPABASE_SECRET_KEY||process.env.SUPABASE_SERVICE_ROLE_KEY||'';
if(!url||!publishable||url.includes('YOUR_PROJECT')||publishable.includes('REPLACE_ME')) {
 console.error('Podesi .env prema .env.example i README.md.');process.exit(1);
}
if(!url.startsWith('https://')&&!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(url)){
 console.error('SUPABASE_URL mora koristiti HTTPS (osim lokalnog testiranja).');process.exit(1);
}
const appUrl=(process.env.APP_URL||'http://localhost:'+String(process.env.PORT||3000)).replace(/\/+$/,'');
if(!/^https:\/\/[^/?#]+(?:\/[^?#]*)?$/.test(appUrl)&&!/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(appUrl)){console.error('APP_URL mora biti javni HTTPS ili localhost URL.');process.exit(1)}
const redirect=encodeURIComponent(appUrl+'/');
const kinds=new Set(['clients','sites','cameras','devices','links','orders','maintenance','inventory','contracts']);
const allowedRoles=new Set(['admin','tech','viewer']);
const sessions=new Map(),attempts=new Map(),duration=24*60*60*1000;
const secure=process.env.SECURE_COOKIE==='1'?'; Secure':'';
const cookie=(token='',maxAge=86400)=>'vm_session='+token+'; HttpOnly; SameSite=Strict; Path=/; Max-Age='+maxAge+secure;
class ApiError extends Error{constructor(status,message){super(message);this.status=status}}
const fail=(status,message)=>{throw new ApiError(status,message)};
const send=(res,status,data,headers={})=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...headers});res.end(JSON.stringify(data))};
const read=async req=>{let b='';for await(const c of req){b+=c;if(b.length>8e6)fail(413,'Zahtjev je prevelik.')}let v;try{v=JSON.parse(b||'{}')}catch{fail(400,'Neispravan JSON.')}if(!v||typeof v!=='object'||Array.isArray(v))fail(400,'Neispravan zahtjev.');return v};
async function supa(endpoint,{method='GET',token,body,admin=false}={}){
 const key=admin?secret:publishable;
 if(!key||key.includes('REPLACE_ME'))fail(503,'Za dodavanje korisnika u aplikaciji podesi SUPABASE_SECRET_KEY u .env ili kreiraj korisnika u Supabase Dashboard-u.');
 const headers={'apikey':key,'Content-Type':'application/json','Accept':'application/json'};
 if(token)headers.Authorization='Bearer '+token;
 else if(key.startsWith('eyJ'))headers.Authorization='Bearer '+key;
 let r;
 try{r=await fetch(url+endpoint,{method,headers,body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(30000)})}catch{fail(502,'Veza sa Supabase projektom nije uspjela. Provjeri URL i internet.')}
 const raw=await r.text();let data;try{data=raw?JSON.parse(raw):null}catch{fail(502,'Supabase je vratio neispravan odgovor.')}
 if(!r.ok){
   const error=data?.message||data?.msg||data?.error_description||data?.error||'Supabase greška.';
   throw new ApiError(r.status===401?401:r.status===403||data?.code==='42501'?403:r.status===429?429:r.status>=500?502:400,String(error));
 }
 return data;
}
const authToken=(email,password)=>supa('/auth/v1/token?grant_type=password',{method:'POST',body:{email,password}});
const rpc=(name,token,body={})=>supa('/rest/v1/rpc/'+name,{method:'POST',token,body});
async function rawProfile(token,id){
 const p=await supa('/rest/v1/vm_profiles?select=id,name,email,role,company_id,invitation_pending&id=eq.'+encodeURIComponent(id),{token});
 return p?.[0];
}
async function profile(token,id){
 const u=await rawProfile(token,id);
 if(!u||!allowedRoles.has(u.role)||!u.company_id||u.invitation_pending)fail(403,'Nalog nije aktiviran. Potvrdi email ili prihvati poziv.');
 return u;
}
const serviceRpc=(name,body)=>supa('/rest/v1/rpc/'+name,{method:'POST',admin:true,body});
const validEmail=x=>typeof x==='string'&&/^\S+@\S+\.\S+$/.test(x)&&x.length<=254;
const validName=x=>typeof x==='string'&&x.trim().length>=2&&x.trim().length<=150;
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(x);
function teamIds(v){if(v===undefined)return [];if(!Array.isArray(v)||v.length>100||!v.every(uuid))fail(400,'Izaberi ispravne timove.');return [...new Set(v)]}
function throttle(req,scope,limit=10){
 const key=scope+':'+req.socket.remoteAddress;let a=attempts.get(key)||{n:0,until:Date.now()+60000};if(Date.now()>a.until)a={n:0,until:Date.now()+60000};if(a.n>=limit)fail(429,'Previše pokušaja. Sačekaj minut.');a.n++;attempts.set(key,a);
}

function setTokens(s,data){
 if(!data?.access_token||!data?.refresh_token)fail(401,'Nije moguće uspostaviti sesiju.');
 s.access=data.access_token;s.refresh=data.refresh_token;s.tokenExpiry=Date.now()+Math.max(1,Number(data.expires_in)||3600)*1000;
}
function sessionId(req){return (req.headers.cookie||'').match(/(?:^|;\s*)vm_session=([a-f0-9]{64})(?:;|$)/)?.[1]}
async function authenticate(req){
 const sid=sessionId(req),s=sessions.get(sid);
 if(!s||s.expires<Date.now()){if(sid)sessions.delete(sid);fail(401,'Potrebna je prijava.')}
 if(s.tokenExpiry<Date.now()+30000){
  if(!s.refreshPromise)s.refreshPromise=(async()=>{try{const d=await supa('/auth/v1/token?grant_type=refresh_token',{method:'POST',body:{refresh_token:s.refresh}});setTokens(s,d)}finally{s.refreshPromise=null}})();
  try{await s.refreshPromise}catch(e){sessions.delete(sid);if(e.status===502)throw e;fail(401,'Sesija je istekla. Prijavi se ponovo.')}
 }
 const u=await profile(s.access,s.userId);return {sid,s,u};
}
const server=http.createServer(async(req,res)=>{
 try{
  const p=new URL(req.url,'http://localhost').pathname;
  if(p.startsWith('/api/')){
   if(!['GET','HEAD'].includes(req.method)&&req.headers.origin&&req.headers.origin!=='http://'+req.headers.host&&req.headers.origin!=='https://'+req.headers.host)fail(403,'Nedozvoljen zahtjev.');
   if(p==='/api/config'&&req.method==='GET')return send(res,200,{demo:false,backend:'supabase'});
   if(p==='/api/register'&&req.method==='POST'){
    throttle(req,'register',4);const b=await read(req);
    if(!validName(b.name)||!validName(b.company)||!validEmail(b.email)||typeof b.password!=='string'||b.password.length<12||b.password.length>128)fail(400,'Unesi firmu, ime, email i lozinku od 12 do 128 znakova.');
    await supa('/auth/v1/signup?redirect_to='+redirect,{method:'POST',body:{email:b.email.trim().toLowerCase(),password:b.password,data:{name:b.name.trim(),vm_company:b.company.trim(),vm_registration:true}}});
    return send(res,200,{ok:true,message:'Provjeri inbox i potvrdi email. Nakon potvrde prijavi se.'});
   }
   if(p==='/api/invite-accept'&&req.method==='POST'){
    throttle(req,'invite-accept',8);const b=await read(req);
    if(typeof b.token!=='string'||b.token.length>8192||typeof b.password!=='string'||b.password.length<12||b.password.length>128)fail(400,'Nevažeći poziv ili lozinka.');
    const authUser=await supa('/auth/v1/user',{token:b.token});
    const member=await rawProfile(b.token,authUser.id);
    if(!member?.invitation_pending||!member.company_id||!['tech','viewer'].includes(member.role)||!authUser.email_confirmed_at)fail(403,'Poziv nije aktivan ili je već iskorišćen.');
    await supa('/auth/v1/user',{method:'PUT',token:b.token,body:{password:b.password}});
    await serviceRpc('vm_accept_invite',{p_id:authUser.id});
    try{await supa('/auth/v1/logout?scope=local',{method:'POST',token:b.token})}catch{}
    return send(res,200,{ok:true});
   }
   if(p==='/api/login'&&req.method==='POST'){
    const ip=req.socket.remoteAddress;let a=attempts.get(ip)||{n:0,until:Date.now()+60000};if(Date.now()>a.until)a={n:0,until:Date.now()+60000};if(a.n>=15)fail(429,'Previše pokušaja. Sačekaj minut.');a.n++;attempts.set(ip,a);
    const b=await read(req);if(typeof b.email!=='string'||typeof b.password!=='string'||!b.email||!b.password)fail(400,'Unesi email i lozinku.');
    let data;try{data=await authToken(b.email.trim().toLowerCase(),b.password)}catch(e){if(e.status===400||e.status===401)fail(401,'Pogrešan email ili lozinka, ili email nije potvrđen.');throw e;}
    const existing=await rawProfile(data.access_token,data.user.id);
    if(existing?.role==='pending'&&!existing.company_id&&data.user.user_metadata?.vm_registration===true&&validName(data.user.user_metadata?.vm_company)&&validName(data.user.user_metadata?.name)){
      await rpc('vm_register_company',data.access_token,{p_name:data.user.user_metadata.vm_company,p_fullname:data.user.user_metadata.name});
    } else if(existing?.invitation_pending&&existing.company_id&&data.user.email_confirmed_at) {
      await serviceRpc('vm_accept_invite',{p_id:data.user.id});
    }
    const u=await profile(data.access_token,data.user.id);
    attempts.delete(ip);const sid=randomBytes(32).toString('hex'),s={userId:data.user.id,expires:Date.now()+duration};setTokens(s,data);
    const old=sessionId(req);if(old)sessions.delete(old);sessions.set(sid,s);
    return send(res,200,u,{'Set-Cookie':cookie(sid)});
   }
   if(p==='/api/logout'&&req.method==='POST'){
    const sid=sessionId(req),s=sessions.get(sid);sessions.delete(sid);
    if(s)try{await supa('/auth/v1/logout?scope=local',{method:'POST',token:s.access})}catch{}
    return send(res,200,{ok:true},{'Set-Cookie':cookie('',0)});
   }
   const {sid,s,u}=await authenticate(req);
   if(p==='/api/state'&&req.method==='GET')return send(res,200,await rpc('vm_state',s.access));
   if(p==='/api/password'&&req.method==='POST'){
    const b=await read(req);
    if(typeof b.current!=='string'||typeof b.password!=='string'||b.password.length<12)fail(400,'Nova lozinka mora imati najmanje 12 znakova.');
    let fresh;try{fresh=await authToken(u.email,b.current)}catch(e){if(e.status===400||e.status===401)fail(400,'Trenutna lozinka nije ispravna.');throw e;}
    if(fresh.user.id!==u.id)fail(403,'Nedozvoljen zahtjev.');
    await supa('/auth/v1/user',{method:'PUT',token:fresh.access_token,body:{password:b.password}});
    for(const [key,session] of sessions)if(session.userId===u.id)sessions.delete(key);
    try{await supa('/auth/v1/logout?scope=global',{method:'POST',token:fresh.access_token})}catch{}
    return send(res,200,{ok:true},{'Set-Cookie':cookie('',0)});
   }
   if(p==='/api/users'&&req.method==='POST'){
    if(u.role!=='admin')fail(403,'Samo administrator.');
    throttle(req,'invite',10);const b=await read(req),teams=teamIds(b.teams);
    if(!validName(b.name)||!validEmail(b.email)||!['tech','viewer'].includes(b.role))fail(400,'Unesi ime, email i ulogu Tehničar ili Viewer.');
    const workspace=await rpc('vm_state',s.access);
    if(teams.some(id=>!workspace.teams?.some(t=>t.id===id)))fail(403,'Tim ne pripada firmi.');
    const result=await supa('/auth/v1/invite?redirect_to='+redirect,{method:'POST',admin:true,body:{email:b.email.trim().toLowerCase(),data:{name:b.name.trim()}}});
    const id=result?.id||result?.user?.id;
    if(!id)fail(502,'Provjeri poziv u Authentication > Users.');
    try{await serviceRpc('vm_attach_invited',{p_actor:u.id,p_id:id,p_name:b.name.trim(),p_role:b.role,p_teams:teams})}catch(e){fail(e.status||400,'Email poziv je poslan, ali član nije povezan. Nalog nema pristup. Provjeri konfiguraciju. '+e.message)}
    return send(res,200,{ok:true});
   }
   const memberRoute=p.match(/^\/api\/users\/([^/]+)$/);
   if(memberRoute&&req.method==='PUT'){
    if(u.role!=='admin'||!uuid(memberRoute[1]))fail(403,'Samo administrator.');
    const b=await read(req);if(!['tech','viewer'].includes(b.role))fail(400,'Dozvoljene uloge: Tehničar i Viewer.');
    return send(res,200,await rpc('vm_member_update',s.access,{p_id:memberRoute[1],p_role:b.role,p_teams:teamIds(b.teams)}));
   }
   const teamRoute=p.match(/^\/api\/teams(?:\/([^/]+))?$/);
   if(teamRoute){
    if(u.role!=='admin')fail(403,'Samo administrator.');
    const id=teamRoute[1],action=req.method==='POST'&&!id?'create':req.method==='PUT'&&uuid(id)?'update':req.method==='DELETE'&&uuid(id)?'delete':null;
    if(!action)fail(405,'Metoda nije podržana.');
    const b=action==='delete'?{}:await read(req);if(action!=='delete'&&(typeof b.name!=='string'||b.name.trim().length<2||b.name.trim().length>100||String(b.description||'').length>1000))fail(400,'Unesi naziv tima i opcioni opis.');
    return send(res,200,await rpc('vm_team_action',s.access,{p_action:action,p_id:id||null,p_name:b.name||'',p_description:String(b.description||'')}));
   }
   const m=p.match(/^\/api\/(\w+)(?:\/([^/]+))?$/);
   if(!m||!kinds.has(m[1]))fail(404,'Nije pronađeno.');
   const [,kind,id]=m;
   const act=req.method==='POST'&&!id?'create':req.method==='PUT'&&id?'update':req.method==='DELETE'&&id?'delete':null;
   if(!act)fail(405,'Metoda nije podržana.');
   if(u.role==='viewer'||u.role==='tech'&&!['cameras','devices','links','orders','maintenance'].includes(kind)||act==='delete'&&u.role!=='admin')fail(403,'Nemaš dozvolu za ovu izmjenu.');
   const body=act==='delete'?{}:await read(req);
   const result=await rpc('vm_mutate',s.access,{p_kind:kind,p_action:act,p_id:id||null,p_data:body});
   return send(res,200,result);
  }
  const files={'/':'index.html','/index.html':'index.html','/app.js':'app.js','/style.css':'style.css'};
  if(!files[p]||!['GET','HEAD'].includes(req.method)){res.writeHead(404);return res.end('Not found')}
  const file=files[p];res.writeHead(200,{'Content-Type':file.endsWith('.js')?'text/javascript; charset=utf-8':file.endsWith('.css')?'text/css; charset=utf-8':'text/html; charset=utf-8','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",'Referrer-Policy':'same-origin'});
  res.end(req.method==='HEAD'?'':fs.readFileSync(path.join(root,'public',file)));
 }catch(e){send(res,e instanceof ApiError?e.status:500,{error:e instanceof ApiError?e.message:'Interna greška servera.'});}
});
setInterval(()=>{const now=Date.now();for(const [id,s] of sessions)if(s.expires<now)sessions.delete(id);for(const [id,a] of attempts)if(a.until<now)attempts.delete(id)},60000).unref();
server.listen(Number(process.env.PORT||3000),process.env.HOST||'127.0.0.1',()=>console.log('VisionMapper Supabase: http://'+(process.env.HOST||'127.0.0.1')+':'+(process.env.PORT||3000)));
