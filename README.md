# CICO HR Management System

Private HR application for Chongqing International Construction Corporation — Kitale–Morpus Road Project.

## What is included
- Responsive single-file web app in `index.html`.
- Supabase Auth sign-in for individual staff accounts.
- PostgreSQL database with Row Level Security (RLS).
- Imported redacted staff index: 336 records (332 active, 4 terminated).
- Employee, attendance, leave, payroll, HSE, training, recruitment, discipline, compliance and settings sections.

## Important security setup (required before staff use)
1. Create a Supabase project at https://supabase.com/ (Free tier can be used to start).
2. In Supabase, open **SQL Editor**, paste and run the complete `supabase-setup.sql`.
3. In Project Settings → API, copy the Project URL and the **anon/public** key. Never use the service_role key in the browser or commit it.
4. Replace `YOUR_SUPABASE_PROJECT_URL` and `YOUR_SUPABASE_ANON_KEY` in `index.html`.
5. In Supabase Authentication settings, set the allowed site URL and redirect URLs for the eventual deployment domain. Disable public sign-ups; accounts should be issued by an administrator.
6. Invite staff from Supabase Authentication. When inviting each user, include user metadata `employee_no` and `full_name` so the profile trigger links the account to the employee record.
7. For the first HR administrator, after their account is created, run this SQL in the Supabase SQL Editor, replacing the email:
   ```sql
   update public.profiles p set role='admin'
   from auth.users u where p.id=u.id and u.email='YOUR_ADMIN_EMAIL';
   ```
   Set other trusted users to `hr`, `finance`, or `manager` as appropriate.
8. Test with a non-admin account and confirm it can only see its own employee, attendance, leave, training and payslip rows. Confirm HR and finance role access separately.

## Hosting
The source repository is private. GitHub Pages on the free plan does not publish Pages from a private repository. Deploy the app to a hosting provider that supports private source deployment and configure its access controls / domain. The app itself requires Supabase Auth; do not publish employee data as static JSON.

## Important notes
- The employee index imported here deliberately excludes national ID, KRA, NSSF, bank and phone details.
- No passwords, salary values, bank details or national identifiers are included.
- Payroll statutory rates and calculations are not hard-coded. Verify current Kenya PAYE, NSSF, SHIF/SHA, Housing Levy and NITA requirements before processing payroll. NITA is an employer levy, not an employee deduction.
- Do not put Supabase service-role credentials in `index.html`.
