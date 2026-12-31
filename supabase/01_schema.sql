-- VisionMapper CCTV Pro · Supabase PostgreSQL 15+
-- Run in SQL Editor of a dedicated Supabase project. No demo passwords, no drops of data.
begin;
create schema if not exists vm_private;
revoke all on schema vm_private from public, anon;
grant usage on schema vm_private to authenticated;

create table if not exists public.vm_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null,
  email text not null,
  role text not null default 'pending' check (role in ('pending','admin','tech','viewer')),
  created_at timestamptz not null default now()
);
create table if not exists public.vm_audit (
  id uuid primary key default gen_random_uuid(),
  at timestamptz not null default now(),
  actor text not null,
  actor_id uuid references auth.users(id) on delete set null,
  action text not null
);
-- Individual module tables; data JSONB matches the existing VisionMapper API.
-- The stored generated columns implement relational integrity and query indexes.
create table if not exists public.vm_clients (
  id text primary key, data jsonb not null,
  constraint vm_clients_data check (jsonb_typeof(data)='object' and data ? 'id' and data->>'id'=id)
);
create table if not exists public.vm_sites (
  id text primary key, data jsonb not null,
  client_id text generated always as (nullif(data->>'clientId','')) stored not null references public.vm_clients(id) on delete restrict,
  constraint vm_sites_data check (jsonb_typeof(data)='object' and data ? 'id' and data->>'id'=id)
);
create table if not exists public.vm_devices (
  id text primary key, data jsonb not null,
  site_id text generated always as (nullif(data->>'siteId','')) stored not null references public.vm_sites(id) on delete restrict,
  constraint vm_devices_data check (jsonb_typeof(data)='object' and data ? 'id' and data->>'id'=id)
);
create table if not exists public.vm_cameras (
  id text primary key, data jsonb not null,
  site_id text generated always as (nullif(data->>'siteId','')) stored not null references public.vm_sites(id) on delete restrict,
  recorder_id text generated always as (nullif(data->>'deviceId','')) stored references public.vm_devices(id) on delete restrict,
  channel text generated always as (nullif(data->>'channel','')) stored,
  constraint vm_cameras_data check (jsonb_typeof(data)='object' and data ? 'id' and data->>'id'=id)
);
create table if not exists public.vm_links (
  id text primary key, data jsonb not null,
  site_id text generated always as (nullif(data->>'siteId','')) stored not null references public.vm_sites(id) on delete restrict,
  source_id text generated always as (nullif(data->>'source','')) stored not null,
  target_id text generated always as (nullif(data->>'target','')) stored not null,
  constraint vm_links_data check (jsonb_typeof(data)='object' and data ? 'id' and data->>'id'=id),
  constraint vm_links_distinct check (source_id<>target_id)
);
create table if not exists public.vm_orders (
  id text primary key, data jsonb not null,
  site_id text generated always as (nullif(data->>'siteId','')) stored not null references public.vm_sites(id) on delete restrict,
  camera_id text generated always as (nullif(data->>'cameraId','')) stored references public.vm_cameras(id) on delete restrict,
  constraint vm_orders_data check (jsonb_typeof(data)='object' and data ? 'id' and data->>'id'=id)
);
create table if not exists public.vm_maintenance (
  id text primary key, data jsonb not null,
  site_id text generated always as (nullif(data->>'siteId','')) stored not null references public.vm_sites(id) on delete restrict,
  constraint vm_maintenance_data check (jsonb_typeof(data)='object' and data ? 'id' and data->>'id'=id)
);
create table if not exists public.vm_inventory (
  id text primary key, data jsonb not null,
  constraint vm_inventory_data check (jsonb_typeof(data)='object' and data ? 'id' and data->>'id'=id)
);
create table if not exists public.vm_contracts (
  id text primary key, data jsonb not null,
  client_id text generated always as (nullif(data->>'clientId','')) stored not null references public.vm_clients(id) on delete restrict,
  site_id text generated always as (nullif(data->>'siteId','')) stored references public.vm_sites(id) on delete restrict,
  constraint vm_contracts_data check (jsonb_typeof(data)='object' and data ? 'id' and data->>'id'=id)
);
create index if not exists vm_sites_client_idx on public.vm_sites(client_id);
create index if not exists vm_devices_site_idx on public.vm_devices(site_id);
create index if not exists vm_cameras_site_idx on public.vm_cameras(site_id);
create unique index if not exists vm_camera_channel_uq on public.vm_cameras(recorder_id,channel) where recorder_id is not null;
create index if not exists vm_links_site_idx on public.vm_links(site_id);
create unique index if not exists vm_links_pair_uq on public.vm_links(site_id,(least(source_id,target_id)),(greatest(source_id,target_id)));
create unique index if not exists vm_links_port_uq on public.vm_links(target_id,(data->>'port')) where nullif(data->>'port','') is not null;
create index if not exists vm_orders_site_idx on public.vm_orders(site_id);
create index if not exists vm_orders_camera_idx on public.vm_orders(camera_id);
create index if not exists vm_maintenance_site_idx on public.vm_maintenance(site_id);
create index if not exists vm_contracts_client_idx on public.vm_contracts(client_id);
create index if not exists vm_contracts_site_idx on public.vm_contracts(site_id);
create index if not exists vm_audit_at_idx on public.vm_audit(at desc);

-- Auth signup never grants operational access. Admin explicitly enables each member.
create or replace function vm_private.on_auth_user()
returns trigger language plpgsql security definer set search_path='' as $$
begin
  insert into public.vm_profiles(id,name,email,role)
  values(new.id,coalesce(nullif(new.raw_user_meta_data->>'name',''),new.email,'Korisnik'),coalesce(new.email,''),'pending')
  on conflict(id) do nothing;
  return new;
end;
$$;
revoke all on function vm_private.on_auth_user() from public, anon, authenticated;
drop trigger if exists visionmapper_auth_profile on auth.users;
create trigger visionmapper_auth_profile after insert on auth.users for each row execute function vm_private.on_auth_user();
insert into public.vm_profiles(id,name,email,role)
select id,coalesce(nullif(raw_user_meta_data->>'name',''),email,'Korisnik'),coalesce(email,''),'pending'
from auth.users on conflict(id) do nothing;

create or replace function vm_private.member_role()
returns text language sql stable security definer set search_path='' as $$
  select role from public.vm_profiles where id=auth.uid()
$$;
revoke all on function vm_private.member_role() from public, anon;
grant execute on function vm_private.member_role() to authenticated;

-- No direct client writes: mutations are validated in the RPC below.
do $$
declare t text;
begin
  foreach t in array array['vm_clients','vm_sites','vm_devices','vm_cameras','vm_links','vm_orders','vm_maintenance','vm_inventory','vm_contracts','vm_audit','vm_profiles'] loop
    execute format('alter table public.%I enable row level security',t);
    execute format('revoke all on public.%I from public, anon, authenticated',t);
    execute format('grant select on public.%I to authenticated',t);
    execute format('drop policy if exists vm_member_read on public.%I',t);
    if t='vm_profiles' then
      execute format('create policy vm_member_read on public.%I for select to authenticated using (id=auth.uid() or ((select vm_private.member_role()) in (''admin'',''tech'',''viewer'') and role<>''pending''))',t);
    else
      execute format('create policy vm_member_read on public.%I for select to authenticated using ((select vm_private.member_role()) in (''admin'',''tech'',''viewer''))',t);
    end if;
  end loop;
end $$;

create or replace view public.vm_records with (security_invoker=true) as
select 'clients'::text kind,id,data from public.vm_clients
union all select 'sites',id,data from public.vm_sites
union all select 'devices',id,data from public.vm_devices
union all select 'cameras',id,data from public.vm_cameras
union all select 'links',id,data from public.vm_links
union all select 'orders',id,data from public.vm_orders
union all select 'maintenance',id,data from public.vm_maintenance
union all select 'inventory',id,data from public.vm_inventory
union all select 'contracts',id,data from public.vm_contracts;
revoke all on public.vm_records from public, anon, authenticated;
grant select on public.vm_records to authenticated;

create or replace function public.vm_state()
returns jsonb language plpgsql stable security invoker set search_path='' as $$
declare result jsonb; k text;
begin
  if coalesce(vm_private.member_role(),'pending') not in ('admin','tech','viewer') then
    raise exception 'Nalog nije aktiviran.' using errcode='42501';
  end if;
  select jsonb_build_object('user',jsonb_build_object('id',id,'name',name,'email',email,'role',role)) into result
    from public.vm_profiles where id=auth.uid();
  foreach k in array array['clients','sites','cameras','devices','links','orders','maintenance','inventory','contracts'] loop
    result:=result||jsonb_build_object(k,coalesce((select jsonb_agg(data order by id) from public.vm_records where kind=k),'[]'::jsonb));
  end loop;
  result:=result||jsonb_build_object('users',coalesce((select jsonb_agg(jsonb_build_object('id',id,'name',name,'email',email,'role',role) order by name) from public.vm_profiles where role<>'pending'),'[]'::jsonb),
    'audit',coalesce((select jsonb_agg(to_jsonb(a) order by a.at desc) from (select id,at,actor,action from public.vm_audit order by at desc limit 100) a),'[]'::jsonb));
  return result;
end $$;
revoke all on function public.vm_state() from public, anon, authenticated;
grant execute on function public.vm_state() to authenticated;

-- Atomic record validation + audit in the database, independent of UI.
create or replace function public.vm_mutate(p_kind text,p_action text,p_id text default null,p_data jsonb default '{}'::jsonb)
returns jsonb language plpgsql security definer set search_path='' as $$
declare role_name text; actor_name text; old_data jsonb; obj jsonb; rec jsonb;
  rid text; tbl text; site text; client text; channel_num numeric; capacity_num numeric; allowed text[];
begin
  select role,name into role_name,actor_name from public.vm_profiles where id=auth.uid();
  if coalesce(role_name,'pending') not in ('admin','tech') then raise exception 'Nemaš dozvolu.' using errcode='42501'; end if;
  if p_kind is null or p_kind not in ('clients','sites','devices','cameras','links','orders','maintenance','inventory','contracts') then raise exception 'Nepoznat modul.'; end if;
  if role_name='tech' and p_kind not in ('devices','cameras','links','orders','maintenance') then raise exception 'Nemaš dozvolu za ovaj modul.' using errcode='42501'; end if;
  if p_action is null or p_action not in ('create','update','delete') then raise exception 'Nepoznata operacija.'; end if;
  if p_action='delete' and role_name<>'admin' then raise exception 'Brisanje je dozvoljeno samo administratoru.' using errcode='42501'; end if;
  -- Serialize application writes so multi-table uniqueness and references are atomic.
  perform pg_advisory_xact_lock(620031);
  tbl:='vm_'||p_kind;
  if p_action<>'create' then
    select data into old_data from public.vm_records where kind=p_kind and id=p_id;
    if old_data is null then raise exception 'Zapis ne postoji.'; end if;
  end if;
  if p_action='delete' then
    if exists(select 1 from public.vm_records r where r.id<>p_id and
       (r.data->>'clientId'=p_id or r.data->>'siteId'=p_id or r.data->>'deviceId'=p_id or r.data->>'cameraId'=p_id or r.data->>'source'=p_id or r.data->>'target'=p_id))
    then raise exception 'Zapis ima povezane podatke. Prvo ukloni veze.'; end if;
    execute format('delete from public.%I where id=$1',tbl) using p_id;
    insert into public.vm_audit(actor,actor_id,action) values(actor_name,auth.uid(),'Obrisano: '||p_kind||' / '||coalesce(old_data->>'name',p_id));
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
  if p_kind in ('sites','contracts') and not exists(select 1 from public.vm_clients where id=client) then raise exception 'Izaberi klijenta.'; end if;
  if p_kind in ('devices','cameras','links','orders','maintenance') and not exists(select 1 from public.vm_sites where id=site) then raise exception 'Izaberi objekat.'; end if;
  if p_kind='contracts' and site is not null and not exists(select 1 from public.vm_sites where id=site and client_id=client) then raise exception 'Objekat ne pripada klijentu.'; end if;
  if p_kind='sites' and exists(select 1 from public.vm_contracts where site_id=rid and client_id<>client) then raise exception 'Prvo uskladi ugovore objekta.'; end if;
  if p_kind='sites' and nullif(obj->>'floorplan','') is not null and (obj->>'floorplan') !~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$' then raise exception 'Tlocrt mora biti PNG, JPEG ili WebP.'; end if;
  if p_kind in ('cameras','devices') then
    if nullif(obj->>'ip','') is not null and exists(select 1 from public.vm_records where kind in ('cameras','devices') and id<>rid and data->>'siteId'=site and data->>'ip'=obj->>'ip') then raise exception 'IP adresa se već koristi na objektu.'; end if;
    if exists(select 1 from public.vm_links where (source_id=rid or target_id=rid) and site_id<>site) then raise exception 'Prvo ukloni veze prije promjene objekta.'; end if;
  end if;
  if p_kind='cameras' then
    if exists(select 1 from public.vm_orders where camera_id=rid and site_id<>site) then raise exception 'Kamera ima naloge na drugom objektu.'; end if;
    if nullif(obj->>'deviceId','') is not null then
      select data into rec from public.vm_devices where id=obj->>'deviceId' and site_id=site and data->>'type' in ('NVR','DVR');
      if rec is null then raise exception 'Snimač mora pripadati objektu.'; end if;
      if coalesce(obj->>'channel','') !~ '^[0-9]{1,6}$' or coalesce(rec->>'capacity','') !~ '^[0-9]{1,6}$' then raise exception 'Unesi ispravan kanal i kapacitet snimača.'; end if;
      channel_num:=(obj->>'channel')::numeric; capacity_num:=(rec->>'capacity')::numeric;
      if channel_num<1 or channel_num>capacity_num then raise exception 'Kanal nije u kapacitetu snimača.'; end if;
      obj:=obj||jsonb_build_object('channel',channel_num::text);
      if exists(select 1 from public.vm_cameras where id<>rid and recorder_id=obj->>'deviceId' and channel=channel_num::text) then raise exception 'Kanal snimača je zauzet.'; end if;
    else obj:=obj||jsonb_build_object('channel',''); end if;
    if (obj ? 'x' and (jsonb_typeof(obj->'x')<>'number' or (obj->>'x')::numeric not between 0 and 100)) or
       (obj ? 'y' and (jsonb_typeof(obj->'y')<>'number' or (obj->>'y')::numeric not between 0 and 100)) then raise exception 'Pozicija kamere mora biti od 0 do 100.'; end if;
  end if;
  if p_kind='devices' then
    if obj->>'type' in ('NVR','DVR') and coalesce(obj->>'capacity','') !~ '^[0-9]{1,6}$' then raise exception 'Unesi broj kanala snimača.'; end if;
    if exists(select 1 from public.vm_cameras where recorder_id=rid) then
      if coalesce(obj->>'type','') not in ('NVR','DVR') or coalesce(obj->>'capacity','') !~ '^[0-9]{1,6}$' then raise exception 'Snimač ima povezane kamere.'; end if;
      if exists(select 1 from public.vm_cameras where recorder_id=rid and (site_id<>site or channel::numeric>(obj->>'capacity')::numeric)) then raise exception 'Promjena nije moguća: snimač ima povezane kamere.'; end if;
    end if;
  end if;
  if p_kind='links' then
    if coalesce(obj->>'source','')=coalesce(obj->>'target','') or
      not exists(select 1 from public.vm_records where kind in ('devices','cameras') and id=obj->>'source' and data->>'siteId'=site) or
      not exists(select 1 from public.vm_records where kind in ('devices','cameras') and id=obj->>'target' and data->>'siteId'=site)
    then raise exception 'Izaberi dva različita uređaja sa istog objekta.'; end if;
    if exists(select 1 from public.vm_links where id<>rid and site_id=site and ((source_id=obj->>'source' and target_id=obj->>'target') or (source_id=obj->>'target' and target_id=obj->>'source'))) then raise exception 'Veza već postoji.'; end if;
    if nullif(obj->>'port','') is not null and exists(select 1 from public.vm_links where id<>rid and target_id=obj->>'target' and data->>'port'=obj->>'port') then raise exception 'Port odredišta je zauzet.'; end if;
  end if;
  if p_kind='orders' and nullif(obj->>'cameraId','') is not null and not exists(select 1 from public.vm_cameras where id=obj->>'cameraId' and site_id=site) then raise exception 'Kamera mora pripadati objektu.'; end if;
  if p_kind='inventory' and (coalesce(obj->>'quantity','') !~ '^[0-9]+(\.[0-9]+)?$' or coalesce(obj->>'minimum','') !~ '^[0-9]+(\.[0-9]+)?$') then raise exception 'Količina i minimum moraju biti nenegativni brojevi.'; end if;
  if p_action='create' then execute format('insert into public.%I(id,data) values($1,$2)',tbl) using rid,obj;
  else execute format('update public.%I set data=$2 where id=$1',tbl) using rid,obj; end if;
  insert into public.vm_audit(actor,actor_id,action) values(actor_name,auth.uid(),(case when p_action='create' then 'Dodato: ' else 'Izmijenjeno: ' end)||p_kind||' / '||coalesce(obj->>'name',rid));
  return obj;
end $$;
revoke all on function public.vm_mutate(text,text,text,jsonb) from public, anon, authenticated;
grant execute on function public.vm_mutate(text,text,text,jsonb) to authenticated;

-- Auth Admin API creates the auth account. Only an existing admin can activate it.
create or replace function public.vm_activate_user(p_id uuid,p_name text,p_role text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare actor_name text;
begin
  if coalesce(vm_private.member_role(),'pending')<>'admin' then raise exception 'Samo administrator.' using errcode='42501'; end if;
  if p_role is null or p_role not in ('admin','tech','viewer') or coalesce(btrim(p_name),'')='' then raise exception 'Neispravna uloga ili ime.'; end if;
  update public.vm_profiles set name=p_name,role=p_role where id=p_id and role='pending';
  if not found then raise exception 'Nalog nije pronađen ili je već aktivan.'; end if;
  select name into actor_name from public.vm_profiles where id=auth.uid();
  insert into public.vm_audit(actor,actor_id,action) values(actor_name,auth.uid(),'Dodat korisnik: '||p_name||' / '||p_role);
  return jsonb_build_object('ok',true);
end $$;
revoke all on function public.vm_activate_user(uuid,text,text) from public, anon, authenticated;
grant execute on function public.vm_activate_user(uuid,text,text) to authenticated;
commit;
notify pgrst, 'reload schema';
