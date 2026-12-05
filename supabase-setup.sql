-- CICO HR Management System: Supabase database setup
-- Run this whole file in Supabase SQL Editor before deploying the app.
create extension if not exists pgcrypto;

create table if not exists public.employees (
  id uuid primary key default gen_random_uuid(),
  employee_no text unique not null,
  full_name text not null,
  position text,
  department text,
  grade text,
  supervisor text,
  contract_end date,
  status text not null default 'Active' check (status in ('Active','Terminated')),
  created_at timestamptz not null default now()
);

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  employee_no text unique references public.employees(employee_no),
  full_name text,
  role text not null default 'employee' check (role in ('employee','hr','finance','manager','admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.attendance (
  id uuid primary key default gen_random_uuid(),
  employee_no text not null references public.employees(employee_no),
  work_date date not null default current_date,
  status text not null check (status in ('Present','Absent','Off','Leave','Overtime')),
  hours numeric(5,2) default 0,
  notes text,
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  unique(employee_no,work_date)
);


-- Bilingual monthly time-sheet fields. Additive only: legacy attendance columns and RLS policies remain unchanged.
alter table public.attendance
  add column if not exists am_in text,
  add column if not exists am_out text,
  add column if not exists pm_in text,
  add column if not exists pm_out text,
  add column if not exists basic_hours numeric(5,2) default 8,
  add column if not exists ot_mon_sat_hours numeric(5,2) default 0,
  add column if not exists ot_sun_hol_hours numeric(5,2) default 0,
  add column if not exists is_holiday boolean default false;

create table if not exists public.leave_requests (
  id uuid primary key default gen_random_uuid(),
  employee_no text not null references public.employees(employee_no),
  leave_type text not null,
  start_date date not null,
  end_date date not null,
  days numeric(6,2),
  reason text,
  status text not null default 'Pending' check (status in ('Pending','Approved','Rejected')),
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz,
  created_at timestamptz not null default now(),
  check (end_date >= start_date)
);

create table if not exists public.payroll_records (
  id uuid primary key default gen_random_uuid(),
  employee_no text not null references public.employees(employee_no),
  pay_period text not null,
  basic_pay numeric(12,2) not null default 0,
  allowances numeric(12,2) not null default 0,
  gross_pay numeric(12,2) not null default 0,
  deductions numeric(12,2) not null default 0,
  net_pay numeric(12,2) not null default 0,
  currency text not null default 'KES',
  created_at timestamptz not null default now(),
  unique(employee_no,pay_period)
);

-- Optional payslip breakdown fields; safe and non-destructive for existing records.
alter table public.payroll_records
 add column if not exists slip_no text,
 add column if not exists wage_rate text default 'Fixed',
 add column if not exists days_worked text default 'Fixed',
 add column if not exists ot_mon_sat text default 'Fixed',
 add column if not exists ot_sun_hol text default 'Fixed',
 add column if not exists housing_allowance numeric(12,2) not null default 0,
 add column if not exists overtime_pay numeric(12,2) not null default 0,
 add column if not exists food_water_allowance numeric(12,2) not null default 0,
 add column if not exists bonus numeric(12,2) not null default 0,
 add column if not exists annual_leave_pay numeric(12,2) not null default 0,
 add column if not exists nssf_deduction numeric(12,2) not null default 0,
 add column if not exists sha_deduction numeric(12,2) not null default 0,
 add column if not exists paye_deduction numeric(12,2) not null default 0,
 add column if not exists housing_levy numeric(12,2) not null default 0,
 add column if not exists union_dues numeric(12,2) not null default 0,
 add column if not exists helb_repayment numeric(12,2) not null default 0,
 add column if not exists cash_paid numeric(12,2) not null default 0,
 add column if not exists penalty numeric(12,2) not null default 0;

alter table public.employees
 add column if not exists national_id text,
 add column if not exists id_no text,
 add column if not exists nssf_no text,
 add column if not exists sha_no text,
 add column if not exists nhif_sha_no text,
 add column if not exists kra_pin text;

-- Payslip-only employee identity view: exposes only fields needed on a payslip.
-- Employees see their own identity fields; Finance/Admin can prepare payroll using
-- these limited fields without being granted access to employee bank details.
create or replace view public.payslip_employee_details
with (security_barrier = true) as
select employee_no, full_name, position, department,
       coalesce(national_id, id_no) as national_id,
       nssf_no, coalesce(sha_no, nhif_sha_no) as sha_no, kra_pin,
       basic_salary
from public.employees
where public.is_finance() or employee_no = public.current_employee_no();
revoke all on public.payslip_employee_details from public, anon;
grant select on public.payslip_employee_details to authenticated;

create table if not exists public.hse_incidents (
  id uuid primary key default gen_random_uuid(),
  incident_date date not null default current_date,
  category text not null,
  description text not null,
  severity text not null default 'Low',
  lost_time boolean not null default false,
  status text not null default 'Open',
  reported_by uuid references auth.users(id),
  created_at timestamptz not null default now()
);

create table if not exists public.training_records (
  id uuid primary key default gen_random_uuid(),
  employee_no text not null references public.employees(employee_no),
  course text not null,
  completed_on date,
  expires_on date,
  status text not null default 'Valid',
  created_at timestamptz not null default now()
);

create table if not exists public.vacancies (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  department text,
  openings integer not null default 1,
  status text not null default 'Open',
  created_at timestamptz not null default now()
);

create table if not exists public.discipline_cases (
  id uuid primary key default gen_random_uuid(),
  employee_no text not null references public.employees(employee_no),
  case_type text not null,
  details text not null,
  status text not null default 'Open',
  created_at timestamptz not null default now()
);

create table if not exists public.compliance_items (
  id uuid primary key default gen_random_uuid(),
  item text not null,
  due_date date,
  status text not null default 'Pending',
  notes text,
  created_at timestamptz not null default now()
);

-- Role and ownership helpers bypass profiles RLS only for the current auth.uid().
-- Restrict EXECUTE to authenticated users; never expose these SECURITY DEFINER helpers to anon.
create or replace function public.current_user_role()
returns text
language sql
stable
security definer
set search_path = pg_catalog
as $
  select lower(btrim(coalesce(
    (select p.role from public.profiles as p where p.id = auth.uid()),
    'employee'
  )))
$;

create or replace function public.current_role()
returns text
language sql
stable
security definer
set search_path = pg_catalog
as $ select public.current_user_role() $;

create or replace function public.current_employee_no()
returns text
language sql
stable
security definer
set search_path = pg_catalog
as $ select p.employee_no from public.profiles as p where p.id = auth.uid() $;

create or replace function public.is_hr()
returns boolean
language sql
stable
security definer
set search_path = pg_catalog
as $ select public.current_user_role() in ('hr','admin','manager') $;

create or replace function public.is_finance()
returns boolean
language sql
stable
security definer
set search_path = pg_catalog
as $ select public.current_user_role() in ('finance','admin') $;

revoke all on function public.current_user_role() from public, anon;
revoke all on function public.current_role() from public, anon;
revoke all on function public.current_employee_no() from public, anon;
revoke all on function public.is_hr() from public, anon;
revoke all on function public.is_finance() from public, anon;
grant execute on function public.current_user_role() to authenticated;
grant execute on function public.current_role() to authenticated;
grant execute on function public.current_employee_no() to authenticated;
grant execute on function public.is_hr() to authenticated;
grant execute on function public.is_finance() to authenticated;

update public.profiles
set role = lower(btrim(role))
where role is distinct from lower(btrim(role));

alter table public.employees enable row level security;
alter table public.profiles enable row level security;
alter table public.attendance enable row level security;
alter table public.leave_requests enable row level security;
alter table public.payroll_records enable row level security;
alter table public.hse_incidents enable row level security;
alter table public.training_records enable row level security;
alter table public.vacancies enable row level security;
alter table public.discipline_cases enable row level security;
alter table public.compliance_items enable row level security;

drop policy if exists "employee profile read" on public.employees;
create policy "employee profile read" on public.employees for select to authenticated
using (public.is_hr() or employee_no = public.current_employee_no());
drop policy if exists "hr employee management" on public.employees;
create policy "hr employee management" on public.employees for all to authenticated
using (public.is_hr()) with check (public.is_hr());

drop policy if exists "profile self or hr read" on public.profiles;
create policy "profile self or hr read" on public.profiles for select to authenticated
using (id = (select auth.uid()) or (select public.is_hr()));
drop policy if exists "hr profile management" on public.profiles;
create policy "hr profile management" on public.profiles for all to authenticated
using (public.is_hr()) with check (public.is_hr());

drop policy if exists "attendance read own or hr" on public.attendance;
create policy "attendance read own or hr" on public.attendance for select to authenticated
using (public.is_hr() or employee_no = public.current_employee_no());
drop policy if exists "hr attendance management" on public.attendance;
create policy "hr attendance management" on public.attendance for all to authenticated
using (public.is_hr()) with check (public.is_hr());
-- Additional read-only access for Finance to import attendance totals into payslips.
-- This is additive and leaves all existing attendance policies unchanged.
do $ begin
  if not exists (
    select 1 from pg_policies
    where schemaname = 'public'
      and tablename = 'attendance'
      and policyname = 'finance attendance read for payroll'
  ) then
    create policy "finance attendance read for payroll"
      on public.attendance for select to authenticated
      using (public.is_finance());
  end if;
end $;


drop policy if exists "leave read own or hr" on public.leave_requests;
create policy "leave read own or hr" on public.leave_requests for select to authenticated
using (public.is_hr() or employee_no = public.current_employee_no());
drop policy if exists "employee submit leave" on public.leave_requests;
create policy "employee submit leave" on public.leave_requests for insert to authenticated
with check (employee_no = public.current_employee_no());
drop policy if exists "hr review leave" on public.leave_requests;
create policy "hr review leave" on public.leave_requests for update to authenticated
using (public.is_hr()) with check (public.is_hr());

drop policy if exists "payroll own or finance" on public.payroll_records;
create policy "payroll own or finance" on public.payroll_records for select to authenticated
using (public.is_finance() or employee_no = public.current_employee_no());
drop policy if exists "finance payroll management" on public.payroll_records;
create policy "finance payroll management" on public.payroll_records for all to authenticated
using (public.is_finance()) with check (public.is_finance());

drop policy if exists "hse read authenticated" on public.hse_incidents;
create policy "hse read own or hr" on public.hse_incidents for select to authenticated
using (public.is_hr() or reported_by = auth.uid());
drop policy if exists "hr hse management" on public.hse_incidents;
create policy "hr hse management" on public.hse_incidents for all to authenticated
using (public.is_hr()) with check (public.is_hr());

drop policy if exists "training own or hr" on public.training_records;
create policy "training own or hr" on public.training_records for select to authenticated
using (public.is_hr() or employee_no = public.current_employee_no());
drop policy if exists "hr training management" on public.training_records;
create policy "hr training management" on public.training_records for all to authenticated
using (public.is_hr()) with check (public.is_hr());

drop policy if exists "vacancies authenticated read" on public.vacancies;
create policy "vacancies authenticated read" on public.vacancies for select to authenticated using (true);
drop policy if exists "hr vacancy management" on public.vacancies;
create policy "hr vacancy management" on public.vacancies for all to authenticated
using (public.is_hr()) with check (public.is_hr());

drop policy if exists "discipline own or hr" on public.discipline_cases;
create policy "discipline own or hr" on public.discipline_cases for select to authenticated
using (public.is_hr() or employee_no = public.current_employee_no());
drop policy if exists "hr discipline management" on public.discipline_cases;
create policy "hr discipline management" on public.discipline_cases for all to authenticated
using (public.is_hr()) with check (public.is_hr());

drop policy if exists "compliance finance hr" on public.compliance_items;
create policy "compliance finance hr" on public.compliance_items for select to authenticated
using (public.is_hr() or public.is_finance());
drop policy if exists "compliance management" on public.compliance_items;
create policy "compliance management" on public.compliance_items for all to authenticated
using (public.is_finance()) with check (public.is_finance());

-- Create a profile automatically when an invited/authenticated user is added.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profiles(id, employee_no, full_name, role)
  values (
    new.id,
    nullif(new.raw_user_meta_data->>'employee_no',''),
    coalesce(new.raw_user_meta_data->>'full_name',''),
    'employee'
  ) on conflict (id) do nothing;
  return new;
end;
$$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

-- Employee roster data is intentionally not embedded in this setup script.
-- Import employee records through the authenticated HR workflow or a secure, access-controlled import.

insert into public.vacancies(title,department,openings,status)
select 'Site HR / Administration Support','Human Resources',1,'Open'
where not exists(select 1 from public.vacancies where title='Site HR / Administration Support');
