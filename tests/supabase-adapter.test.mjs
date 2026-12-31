import {test} from 'node:test';import assert from 'node:assert/strict';import http from 'node:http';import {spawn} from 'node:child_process';import {once} from 'node:events';
const ids={admin:'00000000-0000-4000-8000-000000000001',tech:'00000000-0000-4000-8000-000000000002',viewer:'00000000-0000-4000-8000-000000000003',pending:'00000000-0000-4000-8000-000000000004',newowner:'00000000-0000-4000-8000-000000000005',invite:'00000000-0000-4000-8000-000000000006',team:'00000000-0000-4000-8000-000000000007',other:'00000000-0000-4000-8000-000000000008'};
const company='10000000-0000-4000-8000-000000000001';
const users=Object.fromEntries(Object.keys(ids).filter(k=>!['team','other'].includes(k)).map(k=>[k,{id:ids[k],name:k,email:k+'@test.invalid',role:['admin','tech','viewer'].includes(k)?k:k==='invite'?'tech':'pending',company_id:['admin','tech','viewer','invite'].includes(k)?company:null,invitation_pending:k==='invite'}]));
test('Registration, verification, team and role API boundaries',async()=>{
 const calls=[];const mock=http.createServer(async(req,res)=>{
 const u=new URL(req.url,'http://localhost');let body='';for await(const c of req)body+=c;const b=body?JSON.parse(body):{};
 calls.push({path:u.pathname,query:u.search,headers:req.headers,body:b});
 const send=(s,d)=>{res.writeHead(s,{'Content-Type':'application/json'});res.end(JSON.stringify(d))};
 const role=req.headers.authorization?.replace('Bearer token-',''),user=users[role];
 if(u.pathname==='/auth/v1/signup')return send(200,{user:{id:ids.newowner},session:null});
 if(u.pathname==='/auth/v1/token'){const r=(b.email||'').split('@')[0];const us=users[r];return us&&b.password==='password'?send(200,{access_token:'token-'+r,refresh_token:'refresh-'+r,expires_in:3600,user:{id:us.id,email_confirmed_at:'2026-01-01',user_metadata:r==='newowner'?{vm_registration:true,vm_company:'New Company',name:'Owner'}:{}}}):send(400,{message:'Invalid login credentials'})}
 if(u.pathname==='/rest/v1/vm_profiles')return send(user?200:401,user?[user]:[]);
 if(u.pathname.endsWith('/vm_register_company')){users.newowner.role='admin';users.newowner.company_id='new-company';return send(200,{id:'new-company'})}
 if(u.pathname.endsWith('/vm_state'))return send(200,{user,company:{id:user.company_id,name:'Firm'},teams:[{id:ids.team,name:'Servis'}],teamMembers:[],clients:[],sites:[],cameras:[],devices:[],links:[],orders:[],maintenance:[],inventory:[],contracts:[],users:[],audit:[]});
 if(u.pathname.endsWith('/vm_mutate'))return send(200,{...b.p_data,id:b.p_id||'new'});
 if(u.pathname==='/auth/v1/invite')return req.headers.apikey==='sb_secret_test'?send(200,{id:ids.invite}):send(403,{message:'bad key'});
 if(u.pathname.endsWith('/vm_attach_invited'))return req.headers.apikey==='sb_secret_test'?send(200,{ok:true}):send(403,{message:'bad key'});
 if(u.pathname.endsWith('/vm_accept_invite')){users.invite.invitation_pending=false;return send(200,{ok:true})}
 if(u.pathname.endsWith('/vm_member_update'))return role==='admin'&&b.p_id===ids.tech&&b.p_teams.every(t=>t===ids.team)?send(200,{ok:true}):send(403,{message:'Forbidden'});
 if(u.pathname.endsWith('/vm_team_action'))return role==='admin'?send(200,{ok:true}):send(403,{message:'Forbidden'});
 if(u.pathname==='/auth/v1/user')return send(200,{id:user?.id,email_confirmed_at:'2026-01-01'});
 if(u.pathname==='/auth/v1/logout')return send(200,{ok:true});
 return send(404,{message:'Unknown endpoint'});
 });
 mock.listen(0,'127.0.0.1');await once(mock,'listening');
 const reserve=http.createServer();reserve.listen(0,'127.0.0.1');await once(reserve,'listening');const port=reserve.address().port;await new Promise(r=>reserve.close(r));
 const child=spawn(process.execPath,['server.mjs'],{cwd:new URL('..',import.meta.url),env:{...process.env,PORT:String(port),APP_URL:'http://localhost:'+port,SUPABASE_URL:'http://127.0.0.1:'+mock.address().port,SUPABASE_PUBLISHABLE_KEY:'sb_publishable_test',SUPABASE_SECRET_KEY:'sb_secret_test'}});
 const base='http://127.0.0.1:'+port;const call=async(p,method='GET',body,cookie='')=>{const r=await fetch(base+'/api/'+p,{method,headers:{'Content-Type':'application/json',cookie},body:body===undefined?undefined:JSON.stringify(body)});return{status:r.status,cookie:r.headers.get('set-cookie')?.split(';')[0],data:await r.json()}};
 const login=r=>call('login','POST',{email:r+'@test.invalid',password:'password'});
 try{
 await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>{throw Error('Server failed')})]);
 assert.equal((await call('state')).status,401);
 assert.equal((await call('register','POST',{name:'Owner Test',company:'New Company',email:'newowner@test.invalid',password:'NewPassword123!'})).status,200);
 assert.equal(calls.find(x=>x.path==='/auth/v1/signup').body.data.vm_company,'New Company');
 assert.equal((await login('pending')).status,403);
 assert.equal((await login('newowner')).status,200);assert.equal(users.newowner.role,'admin');
 const a=await login('admin'),t=await login('tech'),v=await login('viewer');assert.equal(a.status,200);
 assert.equal((await call('state','GET',undefined,a.cookie)).data.company.id,company);
 assert.equal((await call('cameras','POST',{name:'camera'},t.cookie)).status,200);
 assert.equal((await call('cameras','POST',{name:'camera'},v.cookie)).status,403);
 assert.equal((await call('teams','POST',{name:'Servis'},t.cookie)).status,403);
 assert.equal((await call('teams','POST',{name:'Servis'},a.cookie)).status,200);
 assert.equal((await call('users','POST',{name:'New Member',email:'invite@test.invalid',role:'admin'},a.cookie)).status,400);
 assert.equal((await call('users','POST',{name:'New Member',email:'invite@test.invalid',role:'tech',teams:[ids.other]},a.cookie)).status,403);
 assert.equal((await call('users','POST',{name:'New Member',email:'invite@test.invalid',role:'tech',teams:[ids.team]},a.cookie)).status,200);
 assert.equal(calls.find(x=>x.path.endsWith('/vm_attach_invited')).headers.apikey,'sb_secret_test');
 assert.equal(calls.find(x=>x.path==='/auth/v1/invite').body.email,'invite@test.invalid');
 assert.equal((await call('users/'+ids.tech,'PUT',{role:'viewer',teams:[ids.team]},a.cookie)).status,200);
 assert.equal((await call('users/'+ids.tech,'PUT',{role:'admin',teams:[]},a.cookie)).status,400);
 assert.equal((await call('users/'+ids.tech,'PUT',{role:'viewer',teams:[]},t.cookie)).status,403);
 assert.equal((await call('users/'+ids.other,'PUT',{role:'viewer',teams:[]},a.cookie)).status,403);
 assert.equal((await call('invite-accept','POST',{token:'token-invite',password:'LongPassword123!'})).status,200);
 assert.equal(users.invite.invitation_pending,false);
 assert.equal((await call('invite-accept','POST',{token:'token-invite',password:'LongPassword123!'})).status,403);
 assert.equal((await fetch(base+'/.env')).status,404);
 assert.ok(!(await (await fetch(base+'/app.js')).text()).includes('sb_secret_test'));
 assert.equal((await call('logout','POST',undefined,a.cookie)).status,200);
 assert.equal((await call('state','GET',undefined,a.cookie)).status,401);
 }finally{child.kill();await once(child,'exit');await new Promise(r=>mock.close(r))}
});
