alter table public.profiles
  add column if not exists is_blocked boolean not null default false;

create table if not exists public.estudapro_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  created_by uuid references auth.users(id) on delete set null
);
alter table public.estudapro_admins enable row level security;
revoke all on table public.estudapro_admins from public, anon;
grant select on table public.estudapro_admins to authenticated;
drop policy if exists "Admins can read their own role" on public.estudapro_admins;
create policy "Admins can read their own role"
  on public.estudapro_admins for select to authenticated
  using (user_id = (select auth.uid()));
revoke insert, update, delete on table public.estudapro_admins from public, anon, authenticated;

create table if not exists public.admin_audit_log (
  id uuid primary key default gen_random_uuid(),
  admin_id uuid not null references auth.users(id) on delete restrict,
  action text not null check (action in ('block_student','unblock_student','delete_student')),
  target_user_id uuid not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists admin_audit_log_created_at_idx on public.admin_audit_log(created_at desc);
alter table public.admin_audit_log enable row level security;
revoke all on table public.admin_audit_log from public, anon, authenticated;
drop policy if exists "No direct client access to admin audit log" on public.admin_audit_log;
create policy "No direct client access to admin audit log"
  on public.admin_audit_log for all to anon, authenticated
  using (false) with check (false);
