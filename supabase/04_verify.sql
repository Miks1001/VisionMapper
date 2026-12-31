-- Read-only verification after schema and admin setup. Expect true RLS,
-- anonymous read=false, authenticated read=true, authenticated direct write=false.
select c.relname as tabela, c.relrowsecurity as rls,
 has_table_privilege('anon',c.oid,'SELECT') as anon_read,
 has_table_privilege('authenticated',c.oid,'SELECT') as member_read,
 has_table_privilege('authenticated',c.oid,'INSERT') as direct_insert,
 has_table_privilege('authenticated',c.oid,'UPDATE') as direct_update,
 has_table_privilege('authenticated',c.oid,'DELETE') as direct_delete
from pg_class c join pg_namespace n on n.oid=c.relnamespace
where n.nspname='public' and c.relkind='r' and c.relname in ('vm_clients','vm_sites','vm_devices','vm_cameras','vm_links','vm_orders','vm_maintenance','vm_inventory','vm_contracts','vm_profiles','vm_audit')
order by c.relname;
select role,count(*) from public.vm_profiles group by role order by role;
select kind,count(*) from public.vm_records group by kind order by kind;
select has_function_privilege('anon','public.vm_mutate(text,text,text,jsonb)','execute') as anon_mutate,
 has_function_privilege('authenticated','public.vm_mutate(text,text,text,jsonb)','execute') as member_rpc,
 has_function_privilege('anon','public.vm_state()','execute') as anon_state,
 has_function_privilege('authenticated','public.vm_state()','execute') as member_state;
