-- VisionMapper v3. Run AFTER 01_schema.sql, once per project.
-- Transaction: existing active v2 users and operational records are assigned to one legacy company.
-- EDIT legacy_name below if desired. No records or auth users are deleted.
begin;
create table if not exists public.vm_companies (
 id uuid primary key default gen_random_uuid(),
 name text not null check (length(btrim(name)) between 2 and 150),
 created_at timestamptz not null default now()
);
alter table public.vm_profiles add column if not exists company_id uuid references public.vm_companies(id) on delete restrict;
alter table public.vm_profiles add column if not exists invitation_pending boolean not null default false;
create table if not exists public.vm_teams (
 id uuid primary key default gen_random_uuid(), company_id uuid not null references public.vm_companies(id) on delete restrict,
 name text not null check (length(btrim(name)) between 2 and 100),
 description text not null default '' check(length(description)<=1000),
 created_at timestamptz not null default now(), unique(company_id,id)
);
create unique index if not exists vm_teams_name_uq on public.vm_teams(company_id,lower(btrim(name)));
create unique index if not exists vm_profiles_company_member_uq on public.vm_profiles(company_id,id);
create table if not exists public.vm_team_members (
 company_id uuid not null references public.vm_companies(id) on delete restrict,
 team_id uuid not null, user_id uuid not null,
 primary key(team_id,user_id),
 foreign key(company_id,team_id) references public.vm_teams(company_id,id) on delete cascade,
 foreign key(company_id,user_id) references public.vm_profiles(company_id,id) on delete cascade
);
do $$
declare t text; legacy uuid; legacy_name text:='Moja firma'; has_records boolean;
begin
 foreach t in array array['vm_clients','vm_sites','vm_devices','vm_cameras','vm_links','vm_orders','vm_maintenance','vm_inventory','vm_contracts','vm_audit'] loop
  execute format('alter table public.%I add column if not exists company_id uuid references public.vm_companies(id) on delete restrict',t);
 end loop;
 select exists(select 1 from public.vm_records) or exists(select 1 from public.vm_audit) into has_records;
 if exists(select 1 from public.vm_profiles where company_id is null and role in ('admin','tech','viewer')) or
    (has_records and not exists(select 1 from public.vm_companies)) then
  if not exists(select 1 from public.vm_profiles where company_id is null and role='admin') then
   raise exception 'Stara baza ima podatke bez administratora. Prvo pokreni 02_first_admin.sql.';
  end if;
  insert into public.vm_companies(name) values(legacy_name) returning id into legacy;
  update public.vm_profiles set company_id=legacy where company_id is null and role in ('admin','tech','viewer');
  foreach t in array array['vm_clients','vm_sites','vm_devices','vm_cameras','vm_links','vm_orders','vm_maintenance','vm_inventory','vm_contracts','vm_audit'] loop
   execute format('update public.%I set company_id=$1 where company_id is null',t) using legacy;
  end loop;
 end if;
 foreach t in array array['vm_clients','vm_sites','vm_devices','vm_cameras','vm_links','vm_orders','vm_maintenance','vm_inventory','vm_contracts','vm_audit'] loop
  execute format('alter table public.%I alter column company_id set not null',t);
  execute format('create index if not exists %I on public.%I(company_id)',t||'_company_idx',t);
 end loop;
end $$;
create or replace function vm_private.company_id()
returns uuid language sql stable security definer set search_path='' as $$
 select company_id from public.vm_profiles where id=auth.uid() and role in ('admin','tech','viewer') and invitation_pending=false
$$;
create or replace function vm_private.member_role()
returns text language sql stable security definer set search_path='' as $$
 select role from public.vm_profiles where id=auth.uid() and company_id is not null and invitation_pending=false
$$;
revoke all on function vm_private.company_id() from public,anon;
grant execute on function vm_private.company_id() to authenticated;
-- Old global activation RPC MUST NOT be callable after multi-tenant migration.
revoke all on function public.vm_activate_user(uuid,text,text) from public,anon,authenticated;
-- RLS is tenant-specific for every table. No direct writes are allowed.
do $$
declare t text;
begin
 foreach t in array array['vm_clients','vm_sites','vm_devices','vm_cameras','vm_links','vm_orders','vm_maintenance','vm_inventory','vm_contracts','vm_audit','vm_profiles','vm_companies','vm_teams','vm_team_members'] loop
  execute format('alter table public.%I enable row level security',t);
  execute format('revoke all on public.%I from public,anon,authenticated',t);
  execute format('grant select on public.%I to authenticated',t);
  execute format('drop policy if exists vm_member_read on public.%I',t);
  if t='vm_profiles' then
   execute format('create policy vm_member_read on public.%I for select to authenticated using (id=auth.uid() or (company_id=(select vm_private.company_id()) and role<>''pending''))',t);
  elsif t='vm_companies' then
   execute format('create policy vm_member_read on public.%I for select to authenticated using (id=(select vm_private.company_id()))',t);
  else
   execute format('create policy vm_member_read on public.%I for select to authenticated using (company_id=(select vm_private.company_id()))',t);
  end if;
 end loop;
end $$;
create or replace view public.vm_records with (security_invoker=true) as
select 'clients'::text kind,id,data,company_id from public.vm_clients
union all select 'sites',id,data,company_id from public.vm_sites
union all select 'devices',id,data,company_id from public.vm_devices
union all select 'cameras',id,data,company_id from public.vm_cameras
union all select 'links',id,data,company_id from public.vm_links
union all select 'orders',id,data,company_id from public.vm_orders
union all select 'maintenance',id,data,company_id from public.vm_maintenance
union all select 'inventory',id,data,company_id from public.vm_inventory
union all select 'contracts',id,data,company_id from public.vm_contracts;
-- Scoped views used by privileged validation RPC: never query another company's data.
do $$
declare t text;
begin
 foreach t in array array['vm_clients','vm_sites','vm_devices','vm_cameras','vm_links','vm_orders','vm_maintenance','vm_inventory','vm_contracts','vm_records'] loop
  execute format('create or replace view vm_private.%I as select * from public.%I where company_id=vm_private.company_id()',t,t);
  execute format('revoke all on vm_private.%I from public,anon,authenticated',t);
 end loop;
end $$;
-- Organization owner: only verified Auth accounts can create a brand-new organization.
create or replace function public.vm_register_company(p_name text,p_fullname text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare cid uuid; p public.vm_profiles%rowtype;
begin
 if auth.uid() is null or not exists(select 1 from auth.users where id=auth.uid() and email_confirmed_at is not null and invited_at is null) then
  raise exception 'Potvrdi email prije registracije firme.' using errcode='42501';
 end if;
 select * into p from public.vm_profiles where id=auth.uid() for update;
 if not found or p.role<>'pending' or p.company_id is not null then raise exception 'Nalog već pripada firmi.' using errcode='42501'; end if;
 if coalesce(length(btrim(p_name)),0) not between 2 and 150 or coalesce(length(btrim(p_fullname)),0) not between 2 and 150 then raise exception 'Unesi naziv firme i ime.'; end if;
 insert into public.vm_companies(name) values(btrim(p_name)) returning id into cid;
 update public.vm_profiles set company_id=cid,name=btrim(p_fullname),role='admin' where id=auth.uid();
 insert into public.vm_audit(company_id,actor,actor_id,action) values(cid,btrim(p_fullname),auth.uid(),'Registrovana firma: '||btrim(p_name));
 return jsonb_build_object('id',cid,'name',btrim(p_name));
end $$;
revoke all on function public.vm_register_company(text,text) from public,anon,authenticated;
grant execute on function public.vm_register_company(text,text) to authenticated;

-- Called ONLY with server secret after Auth Admin invitation returns a new invited user.
create or replace function public.vm_attach_invited(p_actor uuid,p_id uuid,p_name text,p_role text,p_teams uuid[] default '{}')
returns jsonb language plpgsql security definer set search_path='' as $$
declare cid uuid; actor_name text; tid uuid;
begin
 select company_id,name into cid,actor_name from public.vm_profiles where id=p_actor and role='admin' and invitation_pending=false;
 if cid is null or p_role is null or p_role not in ('tech','viewer') or coalesce(length(btrim(p_name)),0) not between 2 and 150 then raise exception 'Nevažeći administrator ili podaci.' using errcode='42501'; end if;
 if not exists(select 1 from auth.users where id=p_id and invited_at is not null) then raise exception 'Nalog nije pozvan.'; end if;
 if exists(select 1 from unnest(coalesce(p_teams,'{}')) as ids(id) where not exists(select 1 from public.vm_teams where company_id=cid and vm_teams.id=ids.id)) then raise exception 'Tim ne pripada firmi.' using errcode='42501'; end if;
 update public.vm_profiles set company_id=cid,name=btrim(p_name),role=p_role,invitation_pending=true where id=p_id and role='pending' and company_id is null;
 if not found then raise exception 'Nalog već pripada firmi ili nije pronađen.'; end if;
 foreach tid in array coalesce(p_teams,'{}') loop insert into public.vm_team_members(company_id,team_id,user_id) values(cid,tid,p_id) on conflict do nothing; end loop;
 insert into public.vm_audit(company_id,actor,actor_id,action) values(cid,actor_name,p_actor,'Pozvan član: '||p_name||' / '||p_role);
 return jsonb_build_object('ok',true);
end $$;
revoke all on function public.vm_attach_invited(uuid,uuid,text,text,uuid[]) from public,anon,authenticated;
grant execute on function public.vm_attach_invited(uuid,uuid,text,text,uuid[]) to service_role;

-- Backend calls after the invite token was verified and the user's password was set in Auth.
create or replace function public.vm_accept_invite(p_id uuid)
returns jsonb language plpgsql security definer set search_path='' as $$
declare cid uuid; member_name text;
begin
 if not exists(select 1 from auth.users where id=p_id and invited_at is not null and email_confirmed_at is not null) then raise exception 'Poziv nije potvrđen.' using errcode='42501'; end if;
 update public.vm_profiles set invitation_pending=false where id=p_id and invitation_pending and company_id is not null and role in ('tech','viewer') returning company_id,name into cid,member_name;
 if cid is null then raise exception 'Poziv nije aktivan.'; end if;
 insert into public.vm_audit(company_id,actor,actor_id,action) values(cid,member_name,p_id,'Prihvaćen poziv u firmu');
 return jsonb_build_object('ok',true);
end $$;
revoke all on function public.vm_accept_invite(uuid) from public,anon,authenticated;
grant execute on function public.vm_accept_invite(uuid) to service_role;

create or replace function public.vm_team_action(p_action text,p_id uuid default null,p_name text default '',p_description text default '')
returns jsonb language plpgsql security definer set search_path='' as $$
declare cid uuid:=vm_private.company_id(); tid uuid; actor_name text;
begin
 if cid is null or coalesce(vm_private.member_role(),'pending')<>'admin' then raise exception 'Samo administrator firme.' using errcode='42501'; end if;
 if p_action='create' then
  insert into public.vm_teams(company_id,name,description) values(cid,btrim(p_name),coalesce(p_description,'')) returning id into tid;
 elsif p_action='update' then
  update public.vm_teams set name=btrim(p_name),description=coalesce(p_description,'') where id=p_id and company_id=cid returning id into tid;
 elsif p_action='delete' then
  delete from public.vm_teams where id=p_id and company_id=cid returning id into tid;
 else raise exception 'Nepoznata operacija.'; end if;
 if tid is null then raise exception 'Tim nije pronađen.'; end if;
 select name into actor_name from public.vm_profiles where id=auth.uid();
 insert into public.vm_audit(company_id,actor,actor_id,action) values(cid,actor_name,auth.uid(),'Tim: '||p_action||' / '||tid::text);
 return jsonb_build_object('id',tid,'ok',true);
end $$;
revoke all on function public.vm_team_action(text,uuid,text,text) from public,anon,authenticated;
grant execute on function public.vm_team_action(text,uuid,text,text) to authenticated;

-- Only admin can replace a team list or switch tech/viewer, never change an admin.
create or replace function public.vm_member_update(p_id uuid,p_role text,p_teams uuid[] default '{}')
returns jsonb language plpgsql security definer set search_path='' as $$
declare cid uuid:=vm_private.company_id(); actor_name text; member_name text; tid uuid;
begin
 if cid is null or coalesce(vm_private.member_role(),'pending')<>'admin' or p_role is null or p_role not in ('tech','viewer') then raise exception 'Samo administrator može mijenjati uloge članova.' using errcode='42501'; end if;
 if exists(select 1 from unnest(coalesce(p_teams,'{}')) as ids(id) where not exists(select 1 from public.vm_teams where company_id=cid and vm_teams.id=ids.id)) then raise exception 'Tim ne pripada firmi.' using errcode='42501'; end if;
 update public.vm_profiles set role=p_role where id=p_id and company_id=cid and role in ('tech','viewer') returning name into member_name;
 if member_name is null then raise exception 'Član nije pronađen ili je administrator.' using errcode='42501'; end if;
 delete from public.vm_team_members where user_id=p_id and company_id=cid;
 foreach tid in array coalesce(p_teams,'{}') loop insert into public.vm_team_members(company_id,team_id,user_id) values(cid,tid,p_id) on conflict do nothing; end loop;
 select name into actor_name from public.vm_profiles where id=auth.uid();
 insert into public.vm_audit(company_id,actor,actor_id,action) values(cid,actor_name,auth.uid(),'Izmijenjen član: '||member_name||' / '||p_role);
 return jsonb_build_object('ok',true);
end $$;
revoke all on function public.vm_member_update(uuid,text,uuid[]) from public,anon,authenticated;
grant execute on function public.vm_member_update(uuid,text,uuid[]) to authenticated;

create or replace function public.vm_state()
returns jsonb language plpgsql stable security invoker set search_path='' as $$
declare result jsonb; k text;
begin
  if coalesce(vm_private.member_role(),'pending') not in ('admin','tech','viewer') then
    raise exception 'Nalog nije aktiviran.' using errcode='42501';
  end if;
  select jsonb_build_object('user',jsonb_build_object('id',id,'name',name,'email',email,'role',role,'companyId',company_id)) into result
    from public.vm_profiles where id=auth.uid();
  foreach k in array array['clients','sites','cameras','devices','links','orders','maintenance','inventory','contracts'] loop
    result:=result||jsonb_build_object(k,coalesce((select jsonb_agg(data order by id) from public.vm_records where kind=k),'[]'::jsonb));
  end loop;
  result:=result||jsonb_build_object('users',coalesce((select jsonb_agg(jsonb_build_object('id',id,'name',name,'email',email,'role',role,'invitationPending',invitation_pending) order by name) from public.vm_profiles where role<>'pending'),'[]'::jsonb),
    'audit',coalesce((select jsonb_agg(to_jsonb(a) order by a.at desc) from (select id,at,actor,action from public.vm_audit order by at desc limit 100) a),'[]'::jsonb));
  result:=result||jsonb_build_object('company',(select jsonb_build_object('id',id,'name',name) from public.vm_companies where id=vm_private.company_id()),
    'teams',coalesce((select jsonb_agg(jsonb_build_object('id',id,'name',name,'description',description) order by name) from public.vm_teams),'[]'::jsonb),
    'teamMembers',coalesce((select jsonb_agg(jsonb_build_object('teamId',team_id,'userId',user_id)) from public.vm_team_members),'[]'::jsonb));
  return result;
end $$;
revoke all on function public.vm_state() from public, anon, authenticated;
grant execute on function public.vm_state() to authenticated;


create or replace function public.vm_mutate(p_kind text,p_action text,p_id text default null,p_data jsonb default '{}'::jsonb)
returns jsonb language plpgsql security definer set search_path='' as $$
declare cid uuid:=vm_private.company_id(); role_name text; actor_name text; old_data jsonb; obj jsonb; rec jsonb;
  rid text; tbl text; site text; client text; channel_num numeric; capacity_num numeric; allowed text[];
begin
  select role,name into role_name,actor_name from public.vm_profiles where id=auth.uid();
  if cid is null or coalesce(role_name,'pending') not in ('admin','tech') then raise exception 'Nemaš dozvolu.' using errcode='42501'; end if;
  if p_kind is null or p_kind not in ('clients','sites','devices','cameras','links','orders','maintenance','inventory','contracts') then raise exception 'Nepoznat modul.'; end if;
  if role_name='tech' and p_kind not in ('devices','cameras','links','orders','maintenance') then raise exception 'Nemaš dozvolu za ovaj modul.' using errcode='42501'; end if;
  if p_action is null or p_action not in ('create','update','delete') then raise exception 'Nepoznata operacija.'; end if;
  if p_action='delete' and role_name<>'admin' then raise exception 'Brisanje je dozvoljeno samo administratoru.' using errcode='42501'; end if;
  -- Serialize application writes so multi-table uniqueness and references are atomic.
  perform pg_advisory_xact_lock(620031);
  tbl:='vm_'||p_kind;
  if p_action<>'create' then
    select data into old_data from vm_private.vm_records where kind=p_kind and id=p_id;
    if old_data is null then raise exception 'Zapis ne postoji.'; end if;
  end if;
  if p_action='delete' then
    if exists(select 1 from vm_private.vm_records r where r.id<>p_id and
       (r.data->>'clientId'=p_id or r.data->>'siteId'=p_id or r.data->>'deviceId'=p_id or r.data->>'cameraId'=p_id or r.data->>'source'=p_id or r.data->>'target'=p_id))
    then raise exception 'Zapis ima povezane podatke. Prvo ukloni veze.'; end if;
    execute format('delete from public.%I where id=$1 and company_id=$2',tbl) using p_id,cid;
    insert into public.vm_audit(company_id,actor,actor_id,action) values(cid,actor_name,auth.uid(),'Obrisano: '||p_kind||' / '||coalesce(old_data->>'name',p_id));
    return jsonb_build_object('ok',true);
  end if;
  if p_data is null or jsonb_typeof(p_data)<>'object' or octet_length(p_data::text)>4500000 then raise exception 'Neispravni ili preveliki podaci.'; end if;
  allowed:=case p_kind
    when 'clients' then array['name','contact','email','phone','status','notes']
    when 'sites' then array['name','clientId','address','status','floorplan','notes']
    when 'devices' then array['name','siteId','type','model','serial','ip','mac','capacity','storage','retention','status','notes']
    when 'cameras' then array['name','siteId','type','model','serial','ip','mac','location','status','resolution','lens','deviceId','channel','installed','warranty','notes','x','y']
    when 'links' then array['siteId','source','target','type','port','length','notes']
    when 'orders' then array['name','siteId','cameraId','type','priority','status','technician','due','description','resolution','hours','cost']
    when 'maintenance' then array['name','siteId','due','interval','status','technician','notes']
    when 'inventory' then array['name','sku','category','quantity','minimum','unit','location','notes']
    when 'contracts' then array['name','clientId','siteId','start','end','sla','price','status','notes']
  end;
  if exists(select 1 from jsonb_each(p_data) e where e.key<>'id' and (not (e.key=any(allowed)) or jsonb_typeof(e.value) not in ('string','number','null'))) then raise exception 'Nepoznata ili nevažeća polja.'; end if;
  rid:=case when p_action='create' then gen_random_uuid()::text else p_id end;
  obj:=coalesce(old_data,'{}'::jsonb)||(p_data-'id')||jsonb_build_object('id',rid);
  site:=nullif(obj->>'siteId',''); client:=nullif(obj->>'clientId','');
  if p_kind<>'links' and coalesce(btrim(obj->>'name'),'')='' then raise exception 'Naziv je obavezan.'; end if;
  if p_kind in ('sites','contracts') and not exists(select 1 from vm_private.vm_clients where id=client) then raise exception 'Izaberi klijenta.'; end if;
  if p_kind in ('devices','cameras','links','orders','maintenance') and not exists(select 1 from vm_private.vm_sites where id=site) then raise exception 'Izaberi objekat.'; end if;
  if p_kind='contracts' and site is not null and not exists(select 1 from vm_private.vm_sites where id=site and client_id=client) then raise exception 'Objekat ne pripada klijentu.'; end if;
  if p_kind='sites' and exists(select 1 from vm_private.vm_contracts where site_id=rid and client_id<>client) then raise exception 'Prvo uskladi ugovore objekta.'; end if;
  if p_kind='sites' and nullif(obj->>'floorplan','') is not null and (obj->>'floorplan') !~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$' then raise exception 'Tlocrt mora biti PNG, JPEG ili WebP.'; end if;
  if p_kind in ('cameras','devices') then
    if nullif(obj->>'ip','') is not null and exists(select 1 from vm_private.vm_records where kind in ('cameras','devices') and id<>rid and data->>'siteId'=site and data->>'ip'=obj->>'ip') then raise exception 'IP adresa se već koristi na objektu.'; end if;
    if exists(select 1 from vm_private.vm_links where (source_id=rid or target_id=rid) and site_id<>site) then raise exception 'Prvo ukloni veze prije promjene objekta.'; end if;
  end if;
  if p_kind='cameras' then
    if exists(select 1 from vm_private.vm_orders where camera_id=rid and site_id<>site) then raise exception 'Kamera ima naloge na drugom objektu.'; end if;
    if nullif(obj->>'deviceId','') is not null then
      select data into rec from vm_private.vm_devices where id=obj->>'deviceId' and site_id=site and data->>'type' in ('NVR','DVR');
      if rec is null then raise exception 'Snimač mora pripadati objektu.'; end if;
      if coalesce(obj->>'channel','') !~ '^[0-9]{1,6}$' or coalesce(rec->>'capacity','') !~ '^[0-9]{1,6}$' then raise exception 'Unesi ispravan kanal i kapacitet snimača.'; end if;
      channel_num:=(obj->>'channel')::numeric; capacity_num:=(rec->>'capacity')::numeric;
      if channel_num<1 or channel_num>capacity_num then raise exception 'Kanal nije u kapacitetu snimača.'; end if;
      obj:=obj||jsonb_build_object('channel',channel_num::text);
      if exists(select 1 from vm_private.vm_cameras where id<>rid and recorder_id=obj->>'deviceId' and channel=channel_num::text) then raise exception 'Kanal snimača je zauzet.'; end if;
    else obj:=obj||jsonb_build_object('channel',''); end if;
    if (obj ? 'x' and (jsonb_typeof(obj->'x')<>'number' or (obj->>'x')::numeric not between 0 and 100)) or
       (obj ? 'y' and (jsonb_typeof(obj->'y')<>'number' or (obj->>'y')::numeric not between 0 and 100)) then raise exception 'Pozicija kamere mora biti od 0 do 100.'; end if;
  end if;
  if p_kind='devices' then
    if obj->>'type' in ('NVR','DVR') and coalesce(obj->>'capacity','') !~ '^[0-9]{1,6}$' then raise exception 'Unesi broj kanala snimača.'; end if;
    if exists(select 1 from vm_private.vm_cameras where recorder_id=rid) then
      if coalesce(obj->>'type','') not in ('NVR','DVR') or coalesce(obj->>'capacity','') !~ '^[0-9]{1,6}$' then raise exception 'Snimač ima povezane kamere.'; end if;
      if exists(select 1 from vm_private.vm_cameras where recorder_id=rid and (site_id<>site or channel::numeric>(obj->>'capacity')::numeric)) then raise exception 'Promjena nije moguća: snimač ima povezane kamere.'; end if;
    end if;
  end if;
  if p_kind='links' then
    if coalesce(obj->>'source','')=coalesce(obj->>'target','') or
      not exists(select 1 from vm_private.vm_records where kind in ('devices','cameras') and id=obj->>'source' and data->>'siteId'=site) or
      not exists(select 1 from vm_private.vm_records where kind in ('devices','cameras') and id=obj->>'target' and data->>'siteId'=site)
    then raise exception 'Izaberi dva različita uređaja sa istog objekta.'; end if;
    if exists(select 1 from vm_private.vm_links where id<>rid and site_id=site and ((source_id=obj->>'source' and target_id=obj->>'target') or (source_id=obj->>'target' and target_id=obj->>'source'))) then raise exception 'Veza već postoji.'; end if;
    if nullif(obj->>'port','') is not null and exists(select 1 from vm_private.vm_links where id<>rid and target_id=obj->>'target' and data->>'port'=obj->>'port') then raise exception 'Port odredišta je zauzet.'; end if;
  end if;
  if p_kind='orders' and nullif(obj->>'cameraId','') is not null and not exists(select 1 from vm_private.vm_cameras where id=obj->>'cameraId' and site_id=site) then raise exception 'Kamera mora pripadati objektu.'; end if;
  if p_kind='inventory' and (coalesce(obj->>'quantity','') !~ '^[0-9]+(\.[0-9]+)?$' or coalesce(obj->>'minimum','') !~ '^[0-9]+(\.[0-9]+)?$') then raise exception 'Količina i minimum moraju biti nenegativni brojevi.'; end if;
  if p_action='create' then execute format('insert into public.%I(id,data,company_id) values($1,$2,$3)',tbl) using rid,obj,cid;
  else execute format('update public.%I set data=$2 where id=$1 and company_id=$3',tbl) using rid,obj,cid; end if;
  insert into public.vm_audit(company_id,actor,actor_id,action) values(cid,actor_name,auth.uid(),(case when p_action='create' then 'Dodato: ' else 'Izmijenjeno: ' end)||p_kind||' / '||coalesce(obj->>'name',rid));
  return obj;
end $$;
revoke all on function public.vm_mutate(text,text,text,jsonb) from public, anon, authenticated;
grant execute on function public.vm_mutate(text,text,text,jsonb) to authenticated;


commit;
notify pgrst, 'reload schema';
