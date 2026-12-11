-- Run once in Supabase: SQL Editor -> paste -> Run. Safe to run again.
-- 1) Lets a doctor see the patients who connected to them (name, username, mobile).
drop function if exists public.my_patients();
create or replace function public.my_patients()
returns table(id uuid, username text, display_name text, phone text)
language sql stable security definer set search_path = public, auth
as $$
  select p.id, p.username, p.display_name, coalesce(u.raw_user_meta_data->>'phone', '')
  from public.profiles p
  join auth.users u on u.id = p.id
  where p.role = 'patient' and p.doctor_id = auth.uid();
$$;
revoke all on function public.my_patients() from public;
grant execute on function public.my_patients() to authenticated;

-- 2) Backup: a doctor may read the profile rows of their own patients.
drop policy if exists "doctor reads own patients" on public.profiles;
create policy "doctor reads own patients" on public.profiles
  for select to authenticated using (doctor_id = auth.uid());

-- 3) Lets a doctor see whether each patient has generated a weekly report and whether it is paid.
--    Returns status only (no report contents), so the report stays locked until it is paid.
drop function if exists public.doctor_report_status();
create or replace function public.doctor_report_status()
returns table(patient_id uuid, code text, week_start text, week_end text, status text, created_at text)
language sql stable security definer set search_path = public
as $$
  select r.patient_id, r.code::text, r.week_start::text, r.week_end::text, r.status::text, r.created_at::text
  from public.reports r
  where r.doctor_id = auth.uid();
$$;
revoke all on function public.doctor_report_status() from public;
grant execute on function public.doctor_report_status() to authenticated;

-- 4) Only doctors who know the access code can create a doctor account (checked on the server).
create or replace function public.check_doctor_code()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if coalesce(new.raw_user_meta_data->>'role', '') = 'doctor'
     and coalesce(new.raw_user_meta_data->>'doctor_code', '') <> 'doc1234off' then
    raise exception 'Invalid doctor access code';
  end if;
  return new;
end $$;
drop trigger if exists check_doctor_code on auth.users;
create trigger check_doctor_code before insert on auth.users
  for each row execute function public.check_doctor_code();

-- 5) Paid weekly food health report for children and parents (Rs 25, unlocks for 7 days).
create table if not exists public.food_reports (
  id uuid primary key default gen_random_uuid(),
  child_id uuid not null references public.profiles(id) on delete cascade,
  requested_by uuid not null,
  code text not null default ('FT-' || upper(substr(md5(random()::text || clock_timestamp()::text), 1, 6))),
  week_start date,
  week_end date,
  status text not null default 'pending',
  pay_ref text,
  created_at timestamptz not null default now()
);
alter table public.food_reports enable row level security;

drop policy if exists "food_reports read" on public.food_reports;
create policy "food_reports read" on public.food_reports for select to authenticated using (
  child_id = auth.uid()
  or exists (select 1 from public.links l where l.parent_id = auth.uid() and l.child_id = food_reports.child_id)
);
drop policy if exists "food_reports create" on public.food_reports;
create policy "food_reports create" on public.food_reports for insert to authenticated with check (
  requested_by = auth.uid() and status = 'pending' and pay_ref is null and (
    child_id = auth.uid()
    or exists (select 1 from public.links l where l.parent_id = auth.uid() and l.child_id = food_reports.child_id)
  )
);

-- the child or a linked parent can send the payment reference; only you can mark it paid
create or replace function public.submit_food_payment(p_id uuid, p_ref text)
returns void language plpgsql security definer set search_path = public
as $$
begin
  update public.food_reports f set pay_ref = left(p_ref, 80)
  where f.id = p_id and f.status <> 'paid' and (
    f.child_id = auth.uid()
    or exists (select 1 from public.links l where l.parent_id = auth.uid() and l.child_id = f.child_id)
  );
end $$;
revoke all on function public.submit_food_payment(uuid, text) from public;
grant execute on function public.submit_food_payment(uuid, text) to authenticated;
