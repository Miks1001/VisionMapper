-- Read-only configuration verification after 05_companies_teams.sql.
select c.relname as tabela, c.relrowsecurity as rls,
 has_table_privilege('anon',c.oid,'SELECT') as anon_read,
 has_table_privilege('authenticated',c.oid,'SELECT') as member_read,
 has_table_privilege('authenticated',c.oid,'INSERT') as direct_insert,
 has_table_privilege('authenticated',c.oid,'UPDATE') as direct_update,
 has_table_privilege('authenticated',c.oid,'DELETE') as direct_delete
from pg_class c join pg_namespace n on n.oid=c.relnamespace
where n.nspname='public' and c.relkind='r' and c.relname in ('vm_clients','vm_sites','vm_devices','vm_cameras','vm_links','vm_orders','vm_maintenance','vm_inventory','vm_contracts','vm_profiles','vm_audit','vm_companies','vm_teams','vm_team_members')
order by c.relname;
-- Expect false for old activation and direct service-only RPCs:
select has_function_privilege('authenticated','public.vm_activate_user(uuid,text,text)','execute') as old_activation_enabled,
 has_function_privilege('authenticated','public.vm_attach_invited(uuid,uuid,text,text,uuid[])','execute') as member_attach_invited,
 has_function_privilege('authenticated','public.vm_accept_invite(uuid)','execute') as member_accept_invite,
 has_function_privilege('anon','public.vm_register_company(text,text)','execute') as anonymous_register_company;
select c.name, count(p.id) as users from public.vm_companies c left join public.vm_profiles p on p.company_id=c.id group by c.id,c.name order by c.name;
