-- 1. Supabase Dashboard > Authentication > Users > Add user > Create new user.
--    Use your real email and a strong password, with Auto Confirm User enabled.
-- 2. Replace the email below with exactly that email. Run this script.
do $$
declare admin_email text := 'ZAMIJENI_OVIM_EMAILOM@example.com';
begin
  if admin_email='ZAMIJENI_OVIM_EMAILOM@example.com' then raise exception 'Prvo upiši svoj email.'; end if;
  insert into public.vm_profiles(id,name,email,role)
  select id,'Administrator',email,'admin' from auth.users where lower(email)=lower(admin_email)
  on conflict(id) do update set role='admin',email=excluded.email;
  if not found then raise exception 'Prvo kreiraj korisnika u Authentication > Users.'; end if;
end $$;
select id,name,email,role from public.vm_profiles where role='admin';
