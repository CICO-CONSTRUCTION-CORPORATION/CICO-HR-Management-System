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

-- Imported from the user's redacted employee index: names and employment details only.
insert into public.employees(employee_no,full_name,position,department,grade,supervisor,contract_end,status)
values
('CICO-0061','Aaron Psinen Kaplei','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','陈朋','2027-02-19','Active'),
('CICO-0335','Abel Kiplimo Chebongen','Welder','Plant & Mechanical','Skilled','郑显杨','2026-11-30','Active'),
('CICO-0167','Aggrey Ochieng Omollo','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0169','Aggrey Oluoch Nyadiero','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0019','Alex Atita Asuga','Bulldozer Operator','Earthworks','Skilled','陈美胜','2026-11-30','Active'),
('CICO-0005','Alex Masai Matumbai','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-04-16','Active'),
('CICO-0262','Alex Moseti Bosire','Labourer','Earthworks','Unskilled','先闻','2026-12-15','Active'),
('CICO-0182','Alex Wekesa','Labourer','Earthworks','Unskilled','雷少华','2026-11-15','Active'),
('CICO-0280','Alex Wepoghe','Canter Driver','Transport & Logistics','Semi-skilled','先闻','2027-03-25','Active'),
('CICO-0037','Alfred Edapal Longole','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0329','Alfred Okwachi Ochilo','Carpenter','Structures (Bridges & Culverts)','Skilled','邹长渊','2026-11-30','Active'),
('CICO-0107','Allan Chepkech Chesang','Shovel Operator','Earthworks','Skilled','韩昌福','2027-02-19','Active'),
('CICO-0324','Allan Ktum Angarkal','Transport&Social Assistant','Management & Administration','Semi-skilled','周理林','2027-09-15','Active'),
('CICO-0110','Ambrose Kiplimo Rop Sang','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-04-16','Active'),
('CICO-0287','Amos Kibet Kiptalam','Mechanic','Plant & Mechanical','Skilled','郑显杨','2026-11-30','Active'),
('CICO-0039','Amos Mwangi Mwaniki','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0042','Amos Simiyu Wamalwa','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0172','Andrew Kibet Andiema','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0318','Andrew Saikwa Kisa','Traffic Intel. Officer','Management & Administration','Semi-skilled','周理林','2027-07-31','Active'),
('CICO-0163','Ann Waithira Njoroge','Procurement Assistant','Finance & Procurement','Supervisory','监理','2027-03-30','Active'),
('CICO-0129','Anna Chesista','Cleaner','Camp & Catering','Unskilled','监理','2027-01-16','Active'),
('CICO-0138','Anneliah Chepchumba Litole','Cleaner','Camp & Catering','Unskilled','监理','2027-01-21','Active'),
('CICO-0015','Antony Mulungi Siribe','Welder','Plant & Mechanical','Skilled','白凯辉','2027-03-16','Active'),
('CICO-0089','Asman Alwen Kibisu','Carpenter','Structures (Bridges & Culverts)','Skilled','甘黎黎','2027-04-15','Active'),
('CICO-0294','Augustino Nene Loropeta','Waterbowser Driver','Transport & Logistics','Semi-skilled','郑显杨','2027-01-21','Active'),
('CICO-0334','Benard Khaemba Wamalwa','Mason','Structures (Bridges & Culverts)','Skilled','邹长渊','2027-02-15','Active'),
('CICO-0004','Benjamin Kimeli','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-04-16','Active'),
('CICO-0323','Benson Awuta Suparenga','Assistant Engineer','Engineering & Survey','Skilled','周理林','2027-08-15','Active'),
('CICO-0243','Benson Kisang Alomai','Canter Driver','Transport & Logistics','Semi-skilled','先闻','2027-04-17','Active'),
('CICO-0141','Beth Wanjiru Maina','Secretary','Management & Administration','Semi-skilled','监理','2027-01-31','Active'),
('CICO-0161','Bonface Buyela Simiyu','Engineer','Engineering & Survey','Skilled','监理','2027-03-17','Active'),
('CICO-0212','Brian Kariuki Karuri','Canter Driver','Transport & Logistics','Semi-skilled','李晖','2027-02-15','Active'),
('CICO-0201','Brian Kiprotich','Shovel Operator','Earthworks','Skilled','雷兆安','2027-02-15','Active'),
('CICO-0070','Brian Moturi','Mechanic','Plant & Mechanical','Skilled','戴海斌','2026-11-19','Active'),
('CICO-0276','Brian Muhindi Kadenge','Roller Operator','Earthworks','Skilled','先闻','2027-02-19','Active'),
('CICO-0248','Carolyne Naliaka Wekesa','Labourer','Earthworks','Unskilled','先闻','2026-11-15','Active'),
('CICO-0325','Catherine Ayanae Akorio','Office Assistant','Management & Administration','Semi-skilled','周理林','2027-09-15','Active'),
('CICO-0123','Ceddy Cherotich Loyana','Cleaner','Camp & Catering','Unskilled','监理','2026-12-31','Active'),
('CICO-0320','Celestine Nanjala Kundu','HRO','Human Resources','Supervisory','周理林','2027-07-31','Active'),
('CICO-0101','Charles Kiptoo Longoris','General Labourer','Earthworks','Unskilled','韩昌福','2026-11-30','Active'),
('CICO-0216','Charles Maina Kashuga','Plumber','Plant & Mechanical','Skilled','刘东','2026-11-30','Active'),
('CICO-0102','Charles Maina Ng''ang''a','Excavator Operator','Earthworks','Skilled','韩昌福','2026-11-30','Active'),
('CICO-0092','Charles Rono Cheruiyot','General Labourer','Earthworks','Unskilled','甘黎黎','2026-11-30','Active'),
('CICO-0026','Charles Wachira Njiri','Canter Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-02-15','Active'),
('CICO-0076','Clare Atabo Edaan','Cook','Camp & Catering','Unskilled','戴海斌','2027-03-15','Active'),
('CICO-0174','Collins Awino Okuthe','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0069','Collins Biwott Koech','Mechanic','Plant & Mechanical','Skilled','戴海斌','2026-11-15','Active'),
('CICO-0290','Collins Juma Ndombi','Mechanic','Plant & Mechanical','Skilled','郑显杨','2026-11-30','Active'),
('CICO-0023','Collins Nyongesa Simiyu','Shovel Operator','Earthworks','Skilled','陈美胜','2027-01-24','Active'),
('CICO-0236','Collins Sigar Wanunda','Pickup Driver','Transport & Logistics','Semi-skilled','卢健','2027-03-16','Active'),
('CICO-0191','Cornelius Kimtai Sirkoi','Pickup Driver','Transport & Logistics','Semi-skilled','雷少华','2027-02-19','Active'),
('CICO-0060','Cosmas Wamalwa Barasa','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','陈朋','2027-02-19','Active'),
('CICO-0002','Dan Ndwiga Muchira','Mechanic','Plant & Mechanical','Skilled','白凯辉','2026-10-16','Terminated'),
('CICO-0319','Daniel Buyayi Kaburu','CLO','Community Liaison','Supervisory','周理林','2027-07-31','Active'),
('CICO-0052','Daniel Chege Kimani','Labourer','Earthworks','Unskilled','陈朋','2026-11-15','Active'),
('CICO-0059','Daniel Chemung''ani Lung''aye','Tipper Driver','Transport & Logistics','Semi-skilled','陈朋','2027-02-15','Active'),
('CICO-0038','Daniel Keitany Kosgei','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0135','Daniel Kemoi Chemosir','Chainman','Engineering & Survey','Skilled','监理','2027-01-21','Active'),
('CICO-0213','Darwin Esekon Ngimoe','Tipper Driver','Transport & Logistics','Semi-skilled','李晖','2027-02-15','Active'),
('CICO-0298','David Erumu Tongolel','Canter Driver','Transport & Logistics','Semi-skilled','郑显杨','2027-02-28','Active'),
('CICO-0094','David Kiplimo Chemonges','Steel Fixer','Structures (Bridges & Culverts)','Skilled','甘黎黎','2027-02-15','Active'),
('CICO-0108','David Nganga Kimani','Drill Operator','Plant & Mechanical','Skilled','韩昌福','2027-03-15','Active'),
('CICO-0238','David Nyongesa Wamalwa','Lead First-Aider','HSE','Supervisory','王聆宇','2027-04-17','Active'),
('CICO-0308','David Ochieng Odeny','Pickup Driver','Transport & Logistics','Semi-skilled','周理林','2026-12-31','Active'),
('CICO-0263','David Onyancha Mwamba','Foreman','Earthworks','Supervisory','先闻','2027-01-15','Active'),
('CICO-0218','David Plimo Lokwakata','Electrician','Plant & Mechanical','Skilled','刘东','2027-01-25','Active'),
('CICO-0018','Davin Ouma Muga','Bulldozer Operator','Earthworks','Skilled','陈美胜','2026-11-30','Active'),
('CICO-0068','Dennis Kipkoech Bett','Mechanic','Plant & Mechanical','Skilled','戴海斌','2027-04-16','Active'),
('CICO-0017','Dennis Mwaibei Karach','Bus Driver','Transport & Logistics','Semi-skilled','陈美胜','2026-11-30','Active'),
('CICO-0053','Dennis Odhiambo Otieno','Lab Technician','Materials Lab / QA-QC','Skilled','陈朋','2026-11-30','Active'),
('CICO-0189','Dennis Pchumba','Labourer','Earthworks','Unskilled','雷少华','2026-11-19','Active'),
('CICO-0211','Dennis Poriot Josphat','Tipper Driver','Transport & Logistics','Semi-skilled','李晖','2027-01-26','Active'),
('CICO-0197','Dennis Simiyu Sikuku','Mechanic','Plant & Mechanical','Skilled','雷兆安','2027-04-28','Active'),
('CICO-0173','Dennis Wamalwa Wafula','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0044','Dickens Korir Ndiema','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0051','Dickson Kilikil Pseret','Labourer','Earthworks','Unskilled','陈朋','2026-11-15','Active'),
('CICO-0332','Dismas Nabangi Cheyewa','Canter Driver','Transport & Logistics','Semi-skilled','邹长渊','2026-11-30','Active'),
('CICO-0241','Dominic Kipyego Muikei','General Labourer','Earthworks','Unskilled','王聆宇','2026-11-30','Active'),
('CICO-0261','Dorcas Ayuma Ongaya','General Labourer','Earthworks','Unskilled','先闻','2026-11-30','Active'),
('CICO-0054','Edward Toroitich Cherono','Material Technician','Materials Lab / QA-QC','Skilled','陈朋','2026-11-30','Active'),
('CICO-0227','Edwin Bindi Mahamba','Carpenter','Structures (Bridges & Culverts)','Skilled','刘隆海','2027-02-15','Active'),
('CICO-0106','Edwin Kiforo Babu','Bulldozer Operator','Earthworks','Skilled','韩昌福','2027-02-19','Active'),
('CICO-0064','Elias Musto Lotiala','Mason','Structures (Bridges & Culverts)','Skilled','陈朋','2027-03-07','Active'),
('CICO-0048','Elias Wanjala Kakai','Shovel Operator','Earthworks','Skilled','陈朋','2027-04-17','Active'),
('CICO-0033','Elijah Otieno Ambasa','Foreman - Structures','Earthworks','Supervisory','陈美胜','2027-02-28','Active'),
('CICO-0242','Eliud Wekesa','Foreman','Earthworks','Supervisory','王聆宇','2027-02-15','Active'),
('CICO-0120','Elizabeth Chepengat','Cook','Camp & Catering','Unskilled','监理','2026-12-31','Active'),
('CICO-0128','Emily Chepkoech Tinyang','Cleaner','Camp & Catering','Unskilled','监理','2027-01-16','Active'),
('CICO-0131','Emily Cheptoo Ripokin','Cook','Camp & Catering','Unskilled','监理','2027-12-31','Active'),
('CICO-0157','Emma Paskalia Auma Thomas','Engineer','Engineering & Survey','Skilled','监理','2027-03-02','Active'),
('CICO-0098','Emmanuel Khaemba Wanyonyi','Canter Driver','Transport & Logistics','Semi-skilled','甘黎黎','2027-03-15','Active'),
('CICO-0224','Emmanuel Kiprop Samoei','Carpenter','Structures (Bridges & Culverts)','Skilled','刘隆海','2026-12-04','Active'),
('CICO-0113','Emmanuel Krop','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','监理','2027-04-23','Active'),
('CICO-0025','Emmanuel Otieno Okongo','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-02-15','Active'),
('CICO-0264','Emmanuel Tongir','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2027-01-21','Active'),
('CICO-0181','Eric Kiptoo Mbain','Labourer','Earthworks','Unskilled','雷少华','2026-11-15','Active'),
('CICO-0274','Eric Nakitare Wafula','Roller Operator','Earthworks','Skilled','先闻','2027-02-19','Active'),
('CICO-0265','Erick Barasa Wanyonyi','Excavator Operator','Earthworks','Skilled','先闻','2027-01-22','Active'),
('CICO-0165','Erick Likuyani Mukuru','Inspector Of Works','Engineering & Survey','Skilled','监理','2027-03-30','Active'),
('CICO-0204','Erick Mwandishi Mulira','Welder','Plant & Mechanical','Skilled','雷兆安','2027-02-19','Active'),
('CICO-0029','Erick Odhiambo Onyango','Foreman','Earthworks','Supervisory','陈美胜','2027-02-17','Active'),
('CICO-0311','Esther Mukhae Mitala','Cook','Camp & Catering','Unskilled','周理林','2027-01-21','Active'),
('CICO-0282','Eugen Chasia Gufwoli','Labourer','Earthworks','Unskilled','郑显杨','2026-11-15','Active'),
('CICO-0170','Evans Alakara Wanyonyi','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0016','Evans Wanjala Waswa','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-04-02','Active'),
('CICO-0119','Everlyne Chepkurui Yegon','Cook','Camp & Catering','Unskilled','监理','2026-12-31','Active'),
('CICO-0145','Faith Chebiwot Kaptoro','Cook','Camp & Catering','Unskilled','监理','2027-02-15','Active'),
('CICO-0307','Faith Jelimo','Cleaner','Camp & Catering','Unskilled','周理林','2026-11-19','Active'),
('CICO-0162','Felix Barasa Wamalwa','Engineer','Engineering & Survey','Skilled','监理','2027-03-17','Active'),
('CICO-0009','Festo Wanyonyi Wamalwa','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-02-15','Active'),
('CICO-0333','Francis Wanyoike Njoroge','General Labourer','Earthworks','Unskilled','邹长渊','2026-12-03','Active'),
('CICO-0021','Fred Barasa Wafula','Semi-Trailer Truck Driver','Transport & Logistics','Semi-skilled','陈美胜','2026-11-30','Active'),
('CICO-0155','Fredrick Odhiambo','Accountant','Finance & Procurement','Supervisory','监理','2027-02-28','Active'),
('CICO-0322','Fredrick Otieno Ochieng','EHS','HSE','Supervisory','周理林','2027-07-31','Active'),
('CICO-0112','Fridah Jepkorir Koskei','Cleaner','Camp & Catering','Unskilled','监理','2027-01-21','Active'),
('CICO-0281','Geoffrey Kiptoo Kapeli','Mechanic','Plant & Mechanical','Skilled','郑显杨','2026-10-02','Terminated'),
('CICO-0254','Geoffrey Lotortodo Mnangat','Labourer','Earthworks','Unskilled','先闻','2026-11-15','Active'),
('CICO-0300','Geoffrey Otieno Oduor','Crane Operator','Plant & Mechanical','Skilled','郑显杨','2027-03-15','Active'),
('CICO-0237','Geoffrey Yeko Kiyapyap','Pickup Driver','Transport & Logistics','Semi-skilled','童宇','2027-03-16','Active'),
('CICO-0279','Geofrey Nyongesa Wangwe','Grader Operator','Earthworks','Skilled','先闻','2027-03-15','Active'),
('CICO-0194','George Captain Wekesa Simiyu','Waterbowser Driver','Transport & Logistics','Semi-skilled','雷少华','2027-03-08','Active'),
('CICO-0159','George Morris Ochieng','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-16','Active'),
('CICO-0225','George Mwangi Kuria','Mason','Structures (Bridges & Culverts)','Skilled','刘隆海','2026-12-05','Active'),
('CICO-0256','George Siwatum Tangulei','General Labourer','Earthworks','Unskilled','先闻','2026-11-30','Active'),
('CICO-0208','George Wanyama','General Labourer','Earthworks','Unskilled','李晖','2026-11-30','Active'),
('CICO-0030','Gilbert Kipsang Kirwa','Shovel Operator','Earthworks','Skilled','陈美胜','2027-02-19','Active'),
('CICO-0056','Godfrey Opidi Ometere','Lab Technician','Materials Lab / QA-QC','Skilled','陈朋','2027-01-20','Active'),
('CICO-0176','Godwin Kemboi Kimeli','Assistant Surveyor','Engineering & Survey','Skilled','监理','2027-03-31','Active'),
('CICO-0137','Grace Atieno','Cook','Camp & Catering','Unskilled','监理','2027-01-21','Active'),
('CICO-0249','Hallan Lokala','Labourer','Earthworks','Unskilled','先闻','2026-11-15','Active'),
('CICO-0244','Haron Nyakoe Moenga','Excavator Operator','Earthworks','Skilled','先闻','2027-04-30','Active'),
('CICO-0166','Hassan Juma Musiko','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0118','Hermatone Pkigen Lochale','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2026-12-31','Active'),
('CICO-0007','Hesbon Odhiambo Othieno','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-04-16','Active'),
('CICO-0219','Hillary Telewa Wanyama','Labourer','Earthworks','Unskilled','刘隆海','2026-11-15','Active'),
('CICO-0229','Hosea Kipchumba Yego','Shovel Operator','Earthworks','Skilled','刘隆海','2027-02-15','Active'),
('CICO-0207','Ian Mmbaitha','Grader Operator','Earthworks','Skilled','李晖','2026-11-30','Active'),
('CICO-0255','Irene Madiga Aganyo','Labourer','Earthworks','Unskilled','先闻','2026-11-15','Active'),
('CICO-0032','Isaac Ateya Osundwa','Shovel Operator','Earthworks','Skilled','陈美胜','2027-02-19','Active'),
('CICO-0148','Isaac Kipkoech Bwambok','Lab Technician','Materials Lab / QA-QC','Skilled','监理','2027-02-20','Active'),
('CICO-0074','Isaac Lotinyang Msto','Office Assistant','Management & Administration','Semi-skilled','戴海斌','2027-02-20','Active'),
('CICO-0045','Isaac Lubale Odinga','Shovel Operator','Earthworks','Skilled','陈美胜','2027-03-31','Active'),
('CICO-0171','Isaac Masata Simiyu','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0231','Isaac Nayere Masambu','Canter Driver','Transport & Logistics','Semi-skilled','刘隆海','2027-03-31','Active'),
('CICO-0178','Isaac Onwonga Odhiambo','Inspector Of Works','Engineering & Survey','Skilled','监理','2027-04-22','Active'),
('CICO-0012','Isaac Simiyu','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-03-15','Active'),
('CICO-0289','Isaac Wanjala Sabwami','Puncture Man','Plant & Mechanical','Skilled','郑显杨','2026-11-30','Active'),
('CICO-0086','Jacinta Jeruto Kilimo','Assistant HR','Human Resources','Supervisory','杜永','2027-08-31','Active'),
('CICO-0126','Jacklyne Cheruto','Cook','Camp & Catering','Unskilled','监理','2027-01-15','Active'),
('CICO-0200','Jackson Kparr','General Labourer','Earthworks','Unskilled','雷兆安','2026-11-30','Active'),
('CICO-0095','Jackson Lowojong Lotunyeny','Gardener','Camp & Catering','Unskilled','甘黎黎','2027-02-15','Active'),
('CICO-0058','Jacob Abomba Wafula','Shovel Operator','Earthworks','Skilled','陈朋','2027-02-15','Active'),
('CICO-0040','Jacob Werunga Kusimba','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0235','James Loyelei Ebei','Chainman','Engineering & Survey','Skilled','卢健','2027-02-21','Active'),
('CICO-0269','James Nyanchoka Arasa','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2027-02-15','Active'),
('CICO-0067','James Ruko Loseny','Mechanic','Plant & Mechanical','Skilled','戴海斌','2027-04-16','Active'),
('CICO-0036','Jamil Abdo Ng''ononini','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0223','Jane Kakuko Kaptaparel','General Labourer','Earthworks','Unskilled','刘隆海','2026-11-30','Active'),
('CICO-0014','Jibonge Edmond Werunga','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-03-16','Active'),
('CICO-0080','Joan Chepngetich','Cleaner','Camp & Catering','Unskilled','杜仁鸿','2026-11-30','Active'),
('CICO-0127','Joan Nafula Wanyonyi','Cook','Camp & Catering','Unskilled','监理','2027-01-15','Active'),
('CICO-0154','Joan Wambui Mwangi','Communications Assistant','Management & Administration','Semi-skilled','监理','2027-02-28','Active'),
('CICO-0297','Joe Mwangi Gitonga','Electrician','Plant & Mechanical','Skilled','郑显杨','2027-02-19','Active'),
('CICO-0140','John Kinyua Karanja','Assistant Surveyor','Engineering & Survey','Skilled','监理','2027-01-26','Active'),
('CICO-0027','John Maina','Long Truck Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-02-15','Active'),
('CICO-0050','John Mmboyi Sakwa','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','陈朋','2027-04-23','Active'),
('CICO-0152','John Odhiambo Dudi','Gym Instructor','Camp & Catering','Unskilled','监理','2027-02-28','Active'),
('CICO-0024','John Tirop Too','Low-Bed Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-02-15','Active'),
('CICO-0065','John Wangila Wechuli','Mason','Structures (Bridges & Culverts)','Skilled','陈朋','2027-03-07','Active'),
('CICO-0214','John Waweru Motanya','Roller Operator','Earthworks','Skilled','李晖','2027-03-08','Active'),
('CICO-0077','Johnevans Ndambiri Gachewa','Tipper Truck Driver','Transport & Logistics','Semi-skilled','杜贺磊','2026-11-30','Active'),
('CICO-0209','Johnstone Lokwawi Ingolan','Foreman - Earthworks','Earthworks','Supervisory','李晖','2026-11-30','Active'),
('CICO-0299','Jonathan Girimani','Mechanic','Plant & Mechanical','Skilled','郑显杨','2027-03-15','Active'),
('CICO-0253','Jonathan Kibet Simatwa','Labourer','Earthworks','Unskilled','先闻','2026-11-15','Active'),
('CICO-0284','Joseph Korobe','Welder','Plant & Mechanical','Skilled','郑显杨','2026-11-19','Active'),
('CICO-0097','Joseph Odeke Achia','Structural Assistant Engineer','Engineering & Survey','Skilled','甘黎黎','2027-02-28','Active'),
('CICO-0010','Joseph Wafula Simiyu','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-02-15','Active'),
('CICO-0043','Joseph Wanjala Walumbe','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0078','Josephat Kipkoech Kirwa','Tipper Driver','Transport & Logistics','Semi-skilled','杜贺磊','2027-02-19','Active'),
('CICO-0031','Josephine Mwanahawa Makokha','Fuel Pump Attendant','Plant & Mechanical','Skilled','陈美胜','2027-02-19','Active'),
('CICO-0272','Joshua Ezra Naibei','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2027-02-15','Active'),
('CICO-0270','Joshua Mumia Dancan','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2027-02-15','Active'),
('CICO-0130','Josphine Akai Losil','Office Assistant','Management & Administration','Semi-skilled','监理','2027-01-20','Active'),
('CICO-0180','Jotham Buyayi Kaburu','Labourer','Earthworks','Unskilled','雷少华','2026-11-15','Active'),
('CICO-0149','Joy Chepchumba Kapero','Cook','Camp & Catering','Unskilled','监理','2027-02-26','Active'),
('CICO-0164','Joy Chepchumba Swai','Sociologist','Community Liaison','Supervisory','监理','2027-03-30','Active'),
('CICO-0314','Judy Jemutai Cheptoo','Pickup Driver','Transport & Logistics','Semi-skilled','周理林','2027-02-21','Active'),
('CICO-0066','Kaprom Korir Luigi','Pickup Driver','Transport & Logistics','Semi-skilled','陈朋','2027-03-15','Active'),
('CICO-0220','Kelvin Nyakeya Kibagendi','Labourer','Earthworks','Unskilled','刘隆海','2026-11-15','Active'),
('CICO-0105','Ken Mugambi','Excavator Operator','Earthworks','Skilled','韩昌福','2027-02-15','Active'),
('CICO-0192','Kennedy Mukala Akonya','Roller Operator','Earthworks','Skilled','雷少华','2027-02-19','Active'),
('CICO-0150','Kennedy Onyango Oguta','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','监理','2027-02-28','Active'),
('CICO-0049','Kenneth Kidiavai Kidiga','Concrete Mixer Truck Driver','Transport & Logistics','Semi-skilled','陈朋','2027-04-21','Active'),
('CICO-0321','Kevin Kibet Kamarich','CLO','Community Liaison','Supervisory','周理林','2027-07-31','Active'),
('CICO-0104','Kevin Kiprop Kosgei','Tipper Driver','Transport & Logistics','Semi-skilled','韩昌福','2027-02-15','Active'),
('CICO-0142','Kevin Korir Masai','Cook','Camp & Catering','Unskilled','监理','2027-02-05','Active'),
('CICO-0205','Kevin Simiyu Mtende','Mechanic','Plant & Mechanical','Skilled','雷兆安','2027-02-19','Active'),
('CICO-0315','Kiplagat Doreen Jepkorir','Eng. Assistant','Engineering & Survey','Skilled','周理林','2027-07-31','Active'),
('CICO-0234','Kokoi Apero Kevin','Chainman','Engineering & Survey','Skilled','卢健','2027-02-21','Active'),
('CICO-0296','Laban Kaniki Lokurowi','Mechanic','Plant & Mechanical','Skilled','郑显杨','2027-02-18','Active'),
('CICO-0309','Lawrence Ochieng Odhiambo','Gardener','Camp & Catering','Unskilled','周理林','2026-12-31','Active'),
('CICO-0144','Leah Chebet Kurgat','Cook','Camp & Catering','Unskilled','监理','2027-02-15','Active'),
('CICO-0132','Leah Chepchumba','Cook','Camp & Catering','Unskilled','监理','2027-12-31','Active'),
('CICO-0221','Leonard Mnangat','Mason','Structures (Bridges & Culverts)','Skilled','刘隆海','2026-11-18','Active'),
('CICO-0210','Leonard Simiyu Mukhebi','Surveyor','Engineering & Survey','Skilled','李晖','2026-11-30','Active'),
('CICO-0001','Linus Kimutai Tanui','Mechanic','Plant & Mechanical','Skilled','白凯辉','2026-10-16','Terminated'),
('CICO-0085','Lodviko Pyego','Pickup Driver','Transport & Logistics','Semi-skilled','杜永','2027-02-19','Active'),
('CICO-0190','Loriwo Norbert Lochaun','Labourer','Earthworks','Unskilled','雷少华','2026-11-19','Active'),
('CICO-0003','Mails Emekui Ekai','Electrician','Plant & Mechanical','Skilled','白凯辉','2027-04-16','Active'),
('CICO-0125','Marcela Cherismoi','Office Assistant - Lab','Materials Lab / QA-QC','Skilled','监理','2027-01-15','Active'),
('CICO-0153','Marion Adhiambo Mwonya','Engineer','Engineering & Survey','Skilled','监理','2027-02-28','Active'),
('CICO-0295','Mark Wekesa Wanyonyi','Mechanic','Plant & Mechanical','Skilled','郑显杨','2027-02-15','Active'),
('CICO-0252','Martha Mbethi Musyoki','Labourer','Earthworks','Unskilled','先闻','2026-11-15','Active'),
('CICO-0222','Martin Wafula Wekesa','Mason','Structures (Bridges & Culverts)','Skilled','刘隆海','2026-11-26','Active'),
('CICO-0122','Mary Wanjiku Macharia','Cook','Camp & Catering','Unskilled','监理','2026-12-31','Active'),
('CICO-0139','Mathew Kimutai Chesanai','Lab Technician','Materials Lab / QA-QC','Skilled','监理','2027-01-24','Active'),
('CICO-0326','Maurice Wanyonyi Wafula','Foreman','Earthworks','Supervisory','邹长渊','2026-11-16','Active'),
('CICO-0013','Melly Koech Bor','Foreman','Earthworks','Supervisory','白凯辉','2027-03-15','Active'),
('CICO-0305','Mercy Akinyi Oyoo','Health And Safety Assistant','HSE','Supervisory','周理林','2027-10-16','Active'),
('CICO-0134','Mercy Cheptoo Sortum','Cleaner','Camp & Catering','Unskilled','监理','2027-01-21','Active'),
('CICO-0117','Mercy Jemtai Kiloo','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','监理','2026-11-24','Active'),
('CICO-0063','Meshack Omondi Nyumba','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','陈朋','2027-02-19','Active'),
('CICO-0202','Micah Kiptoo Tomengor','Mechanic','Plant & Mechanical','Skilled','雷兆安','2027-02-19','Active'),
('CICO-0240','Michael Krop','Labourer','Earthworks','Unskilled','王聆宇','2026-11-25','Active'),
('CICO-0328','Michael Ouma Khisa','General Labourer','Earthworks','Unskilled','邹长渊','2026-11-30','Active'),
('CICO-0313','Michael Simiyu Wamalwa','Cleaner','Camp & Catering','Unskilled','周理林','2027-02-19','Active'),
('CICO-0115','Milcah Chemtai Tumkou','Cleaner','Camp & Catering','Unskilled','监理','2026-11-19','Active'),
('CICO-0081','Milka Chepkemboi Lelei','Labourer','Earthworks','Unskilled','杜永','2026-11-15','Active'),
('CICO-0124','Mishel Biyaki','Cleaner','Camp & Catering','Unskilled','监理','2026-12-31','Active'),
('CICO-0293','Monica Chehuru Atom','Pickup Driver','Transport & Logistics','Semi-skilled','郑显杨','2027-01-16','Active'),
('CICO-0028','Moses Amodoi Asudokomol','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-02-15','Active'),
('CICO-0288','Moses Kile Yangan','Mechanic','Plant & Mechanical','Skilled','郑显杨','2026-11-30','Active'),
('CICO-0057','Moses Ndivo Kingoo','Lab Manager','Materials Lab / QA-QC','Skilled','陈朋','2027-01-23','Active'),
('CICO-0302','Moses Njalale Kamulamba','Mechanic','Plant & Mechanical','Skilled','郑显杨','2027-03-16','Active'),
('CICO-0109','Moss Emmanuel Kirui','Tipper Driver','Transport & Logistics','Semi-skilled','韩昌福','2027-03-15','Active'),
('CICO-0008','Mourice Mzee Walunywa','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-01-15','Active'),
('CICO-0260','Munir Mohammed Akbar','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2026-11-30','Active'),
('CICO-0146','Naomi Esinyen Ekale','Cleaner','Camp & Catering','Unskilled','监理','2027-02-15','Active'),
('CICO-0041','Nashoki Hillman Dominic','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0301','Natembea David Wafula','Low-Bed Driver','Transport & Logistics','Semi-skilled','郑显杨','2027-03-15','Active'),
('CICO-0046','Nelly Cheruto Chepsikor','Concrete Mixer/Batching Room Controller','Earthworks','Skilled','陈朋','2027-04-16','Active'),
('CICO-0257','Nelson Mandela Mulongo','General Labourer','Earthworks','Unskilled','先闻','2026-11-30','Active'),
('CICO-0006','Nelson Mudenyo Otego','Mechanic','Plant & Mechanical','Skilled','白凯辉','2027-04-16','Active'),
('CICO-0011','Nelson Zehemu Kemermuk','Canter Driver','Transport & Logistics','Semi-skilled','白凯辉','2027-02-19','Active'),
('CICO-0083','Nicholas Tanui Kipruto','Crane Operator','Plant & Mechanical','Skilled','杜永','2027-02-15','Active'),
('CICO-0093','Nicodemus Oteri','Foreman','Earthworks','Supervisory','甘黎黎','2027-01-23','Active'),
('CICO-0206','Norah Cheruto Raimon','General Labourer','Earthworks','Unskilled','李晖','2026-11-30','Active'),
('CICO-0275','Norbat Omondi Ondego','Surveyor','Engineering & Survey','Skilled','先闻','2027-02-19','Active'),
('CICO-0267','Obadiah Kipketer','Labourer','Earthworks','Unskilled','先闻','2027-02-15','Active'),
('CICO-0259','Oliver Bahati Wanyama','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2026-11-30','Active'),
('CICO-0188','Otieno Austine Mikwa','Assistant Surveyor','Engineering & Survey','Skilled','雷少华','2026-11-16','Active'),
('CICO-0230','Patrick Mwangi Peter','Excavator Operator','Earthworks','Skilled','刘隆海','2027-02-15','Active'),
('CICO-0226','Patrick Obucho Pukukol','General Labourer','Earthworks','Unskilled','刘隆海','2026-12-05','Active'),
('CICO-0114','Patrick Ongol Opiyo','Chainman','Engineering & Survey','Skilled','监理','2027-04-30','Active'),
('CICO-0073','Paul Lorien Taip','Welder','Plant & Mechanical','Skilled','戴海斌','2027-02-15','Active'),
('CICO-0250','Paul Murunga Situma','Labourer','Earthworks','Unskilled','先闻','2026-11-15','Active'),
('CICO-0198','Paul Posita Wasike','Welder','Plant & Mechanical','Skilled','雷兆安','2026-11-16','Active'),
('CICO-0096','Paul Wafula Mitala','Foreman','Earthworks','Supervisory','甘黎黎','2027-02-18','Active'),
('CICO-0168','Paulo William Ngeleyo','Pickup Driver','Transport & Logistics','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0133','Periz Chelimo','Cook','Camp & Catering','Unskilled','监理','2027-01-21','Active'),
('CICO-0271','Peter Muraya Kenjo','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2027-02-15','Active'),
('CICO-0292','Peter Wekesa Pepela','Labourer','Earthworks','Unskilled','郑显杨','2026-12-15','Active'),
('CICO-0075','Philbrick Ekuwom Mawaa','Tipper Driver','Transport & Logistics','Semi-skilled','戴海斌','2027-03-15','Active'),
('CICO-0331','Phillip Waswa Macheso','Carpenter','Structures (Bridges & Culverts)','Skilled','邹长渊','2026-11-30','Active'),
('CICO-0258','Pison Okoth Onyango','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2026-11-30','Active'),
('CICO-0217','Pius Nyongesa Wekesa','Electrician','Plant & Mechanical','Skilled','刘东','2027-01-25','Active'),
('CICO-0312','Rajab Powon Ywapamoi','Pickup Driver','Transport & Logistics','Semi-skilled','周理林','2027-02-15','Active'),
('CICO-0047','Raphael Lokolio Longomo','Lab Technician','Materials Lab / QA-QC','Skilled','陈朋','2027-04-17','Active'),
('CICO-0251','Raphael Mambo Kimilu','Labourer','Earthworks','Unskilled','先闻','2026-11-15','Active'),
('CICO-0084','Rehema Nekesa Mulumba','Cook','Camp & Catering','Unskilled','杜永','2027-02-19','Active'),
('CICO-0285','Reuben Brown Lunani Saidi','Mechanic - Grade Iii','Plant & Mechanical','Skilled','郑显杨','2026-11-30','Active'),
('CICO-0020','Reuben Kipchirchir Kibet','Long Truck Driver','Transport & Logistics','Semi-skilled','陈美胜','2026-11-30','Active'),
('CICO-0185','Reuben Pterer Joseph','Labourer','Earthworks','Unskilled','雷少华','2026-11-15','Active'),
('CICO-0062','Reuben Toroitich Lomaa','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','陈朋','2027-02-19','Active'),
('CICO-0082','Reuben Turoitich Musto','Labourer','Earthworks','Unskilled','杜永','2027-02-07','Active'),
('CICO-0177','Rhoda Kosgei','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','监理','2027-03-31','Active'),
('CICO-0055','Richard Kwite Chemosir','Pickup Driver','Transport & Logistics','Semi-skilled','陈朋','2026-12-05','Active'),
('CICO-0239','Rionosil Musa Lotwari','Labourer','Earthworks','Unskilled','王聆宇','2026-11-21','Active'),
('CICO-0079','Rispah Jepkoech Lagat','Fuel Pump Attendant','Plant & Mechanical','Skilled','杜贺磊','2027-03-15','Active'),
('CICO-0099','Robert Chirchir Kiptanui','Semi-Trailer Truck Driver','Transport & Logistics','Semi-skilled','甘黎黎','2027-03-17','Active'),
('CICO-0278','Robert Ekarate Moru','Paver Assistant','Earthworks','Skilled','先闻','2027-03-15','Active'),
('CICO-0147','Robert Kamau Ngugi','Lab Technician','Materials Lab / QA-QC','Skilled','监理','2027-02-19','Active'),
('CICO-0183','Robert Mnangat Nguriaki','Labourer','Earthworks','Unskilled','雷少华','2026-11-15','Active'),
('CICO-0035','Robert Pkiach Kaperur','Tipper Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0316','Rodah Jepkemoi Kiplagat','Secretary/Administrator','Management & Administration','Semi-skilled','周理林','2027-07-31','Active'),
('CICO-0266','Rodgers Terere Chelokoyi','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2027-02-15','Active'),
('CICO-0336','Ronnie Kipsangi Chirchir','Assistant Engineer','Engineering & Survey','Skilled','周理林','2027-06-30','Active'),
('CICO-0072','Roy Wanjala Barasa','Mechanic','Plant & Mechanical','Skilled','戴海斌','2027-02-15','Active'),
('CICO-0310','Sabina Kinya','Assistant Structural Engineer','Engineering & Survey','Skilled','周理林','2027-01-15','Active'),
('CICO-0151','Sally Kadenge Amendi','Lab Attendant','Materials Lab / QA-QC','Semi-skilled','监理','2027-02-28','Active'),
('CICO-0277','Sammy Simiyu Wekesa','Foreman','Earthworks','Supervisory','先闻','2027-02-26','Active'),
('CICO-0327','Samson Nambiri Juma','Mason','Structures (Bridges & Culverts)','Skilled','邹长渊','2026-11-30','Active'),
('CICO-0291','Samuel Ekeno Diko','Welder','Plant & Mechanical','Skilled','郑显杨','2026-12-07','Active'),
('CICO-0179','Samwel Kipyego Lomoywara','Foreman','Earthworks','Supervisory','雷少华','2027-04-30','Active'),
('CICO-0022','Samwel Ngugi Waweru','Excavator Operator','Earthworks','Skilled','陈美胜','2026-11-30','Active'),
('CICO-0203','Shadrack Mwaniki Mumbi','Mechanic','Plant & Mechanical','Skilled','雷兆安','2027-02-19','Active'),
('CICO-0195','Shadrack Onserio','Excavator Operator','Earthworks','Skilled','雷少华','2027-03-15','Active'),
('CICO-0087','Shadrack Pkemoi Losidok','Canter Driver','Transport & Logistics','Semi-skilled','范永川','2026-11-30','Active'),
('CICO-0136','Sharleen Ingonga','Cook','Camp & Catering','Unskilled','监理','2027-01-21','Active'),
('CICO-0143','Sharon Jepkogei Kiplagat','Cook','Camp & Catering','Unskilled','监理','2027-02-15','Active'),
('CICO-0215','Silvanus Dickson Oluoch','Labourer','Earthworks','Unskilled','刘东','2026-11-30','Active'),
('CICO-0196','Silvester Karani Endesia','Roller Operator','Earthworks','Skilled','雷少华','2027-03-15','Active'),
('CICO-0071','Simeon Ngolereng Riwon','Assistant Environment','HSE','Supervisory','戴海斌','2027-01-31','Active'),
('CICO-0116','Simion Ruto Nguriareng','Chainman','Engineering & Survey','Skilled','监理','2027-05-21','Active'),
('CICO-0090','Simon Sembelo','Gardener','Camp & Catering','Unskilled','甘黎黎','2026-11-30','Active'),
('CICO-0273','Sospeter Kabiemit Chebonei','Tipper Driver','Transport & Logistics','Semi-skilled','先闻','2027-02-16','Active'),
('CICO-0187','Spenser Mnangat','Assistant Surveyor','Engineering & Survey','Skilled','雷少华','2026-11-15','Active'),
('CICO-0228','Stanely Ngugi Gichia','Steel Fixer','Structures (Bridges & Culverts)','Skilled','刘隆海','2027-02-15','Active'),
('CICO-0247','Stella Nekesa Wanjala','Labourer','Earthworks','Unskilled','先闻','2026-11-15','Active'),
('CICO-0111','Stephen Cheptulel Mnangat','Chainman','Engineering & Survey','Skilled','监理','2027-04-17','Active'),
('CICO-0304','Stephen Ekai Kimemiya','Pickup Driver','Transport & Logistics','Semi-skilled','周理林','2027-04-15','Active'),
('CICO-0186','Stephen Rotich Arekow','Labourer','Earthworks','Unskilled','雷少华','2026-11-15','Active'),
('CICO-0232','Sydney Gilead Kawawo','Surveyor','Engineering & Survey','Skilled','卢健','2027-02-04','Active'),
('CICO-0233','Sylvanus Erukudi Elimlim','Chainman','Engineering & Survey','Skilled','卢健','2027-02-21','Active'),
('CICO-0158','Ted Kiprotich Langat','Engineer','Engineering & Survey','Skilled','监理','2027-03-12','Active'),
('CICO-0156','Thomas Kipruto Kiplagat','Sociologist','Community Liaison','Supervisory','监理','2027-02-28','Active'),
('CICO-0091','Timothy Kiprono Cheruiyot','Gardener','Camp & Catering','Unskilled','甘黎黎','2026-11-30','Active'),
('CICO-0330','Timothy Muchesia','Mason','Structures (Bridges & Culverts)','Skilled','邹长渊','2026-11-30','Active'),
('CICO-0283','Timothy Pepela Nalungo','Labourer','Earthworks','Unskilled','郑显杨','2026-11-15','Active'),
('CICO-0303','Titus Kipchirchir','Mechanic','Plant & Mechanical','Skilled','郑显杨','2027-03-31','Active'),
('CICO-0245','Titus Klatan Pachu','Foreman','Earthworks','Supervisory','先闻','2027-04-30','Active'),
('CICO-0184','Titus Krop Remor','Labourer','Earthworks','Unskilled','雷少华','2026-11-15','Active'),
('CICO-0100','Titus Werunga','Labourer','Earthworks','Unskilled','韩昌福','2026-11-10','Active'),
('CICO-0199','Tony Manzi Mwenga','Welder','Plant & Mechanical','Skilled','雷兆安','2026-11-16','Terminated'),
('CICO-0160','Valentine Kemunto Mangara','Chainlady','Engineering & Survey','Skilled','监理','2027-03-17','Active'),
('CICO-0034','Victor Kipg''eno Kirui','Semi-Trailer Truck Driver','Transport & Logistics','Semi-skilled','陈美胜','2027-03-15','Active'),
('CICO-0268','Victor Marko Chepkombe','Roller Operator','Earthworks','Skilled','先闻','2027-02-15','Active'),
('CICO-0317','Vincent Hosea','OHS','HSE','Supervisory','周理林','2027-07-31','Active'),
('CICO-0286','Vincent Onono Oruko','Greaser','Plant & Mechanical','Skilled','郑显杨','2026-11-30','Active'),
('CICO-0121','Vivian Cherotich Lorengei','Cook','Camp & Catering','Unskilled','监理','2026-12-31','Active'),
('CICO-0088','Walter Wafula','Mason','Structures (Bridges & Culverts)','Skilled','范永川','2027-03-07','Active'),
('CICO-0193','Wesley Kipchirchir','Excavator Operator','Earthworks','Skilled','雷少华','2027-02-19','Active'),
('CICO-0306','Wilkista Chepkemoi Masai','Cook','Camp & Catering','Unskilled','周理林','2027-01-19','Active'),
('CICO-0175','William Ngaira Muyembe','Assistant Surveyor','Engineering & Survey','Skilled','监理','2027-03-31','Active'),
('CICO-0103','Willy Kwemoi Murunga','Excavator Operator','Earthworks','Skilled','韩昌福','2027-02-15','Active'),
('CICO-0246','Winnie Nekesa Bulalo','Labourer','Earthworks','Unskilled','先闻','2027-01-31','Active')
on conflict(employee_no) do update set
full_name=excluded.full_name, position=excluded.position, department=excluded.department,
grade=excluded.grade, supervisor=excluded.supervisor, contract_end=excluded.contract_end, status=excluded.status;

insert into public.vacancies(title,department,openings,status)
select 'Site HR / Administration Support','Human Resources',1,'Open'
where not exists(select 1 from public.vacancies where title='Site HR / Administration Support');
